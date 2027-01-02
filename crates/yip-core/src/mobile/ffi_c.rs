#![deny(unsafe_code)]

//! Universal C-ABI exports for mobile VPN tunnel integrations (e.g. Apple NetworkExtension).

use crate::errors::YipError;
use crate::mobile::channel::{BufferPacketChannel, BufferPacketController, EgressProtector};
use crate::mobile::engine::{MobilePeer, MobileStats, MobileTunnelEngine, MobileTunnelHandle};
use crate::mobile::ffi_jni::get_or_init_tokio_handle;
use crate::mobile::handles::HandleRegistry;
use crate::mobile::MobileConfig;

/// Default MTU for iOS NetworkExtension tunnels to prevent fragmentation on cellular networks.
pub const DEFAULT_IOS_MTU: u16 = 1380;

/// Every tunnel the C callers hold. See [`super::handles`].
static TUNNELS: HandleRegistry<YipMobileTunnelWrapper> = HandleRegistry::new();

/// Opaque C handle representing a mobile tunnel session: a number in the
/// shape of a pointer, which nothing may read through.
#[repr(C)]
pub struct YipMobileHandle {
    _private: [u8; 0],
}

/// Internal wrapper holding the active mobile tunnel engine handle and packet queues.
pub struct YipMobileTunnelWrapper {
    tunnel_handle: std::sync::Mutex<Option<MobileTunnelHandle>>,
    controller: std::sync::Mutex<BufferPacketController>,
    proxy: std::sync::Mutex<Option<std::sync::Arc<crate::mobile::proxy::UserSpaceProxy>>>,
}

#[derive(serde::Deserialize)]
struct MobileConfigPayload {
    #[serde(flatten)]
    config: MobileConfig,
    #[serde(default)]
    peers: Vec<MobilePeer>,
    #[serde(default)]
    bind_addr: Option<String>,
}

impl YipMobileTunnelWrapper {
    /// Creates a new tunnel wrapper with specified config, peers, and optional bind address.
    pub fn new_with_peers(
        mut config: MobileConfig,
        peers: Vec<MobilePeer>,
        bind_addr: Option<&str>,
    ) -> Result<*mut YipMobileHandle, YipError> {
        if config.mtu == 0 {
            config.mtu = DEFAULT_IOS_MTU;
        }

        let rt_handle = get_or_init_tokio_handle()
            .map_err(|e| YipError::Io(format!("Failed to initialize Tokio runtime: {e}")))?;
        let _guard = rt_handle.enter();

        let (channel, controller) = BufferPacketChannel::pair(256);
        let bind_str = bind_addr.unwrap_or("[::]:0");
        let engine = MobileTunnelEngine::with_bind_addr_str(
            Box::new(channel),
            EgressProtector::default(),
            config,
            peers,
            bind_str,
        )?;

        let tunnel_handle = engine.start();
        let handle = TUNNELS.insert(Self {
            tunnel_handle: std::sync::Mutex::new(Some(tunnel_handle)),
            controller: std::sync::Mutex::new(controller),
            proxy: std::sync::Mutex::new(None),
        });
        Ok(std::ptr::without_provenance_mut(handle))
    }

    /// The tunnel behind a handle, unless it was destroyed.
    pub fn from_handle(handle: *mut YipMobileHandle) -> Option<std::sync::Arc<Self>> {
        TUNNELS.get(handle.addr())
    }

    /// Checks if the tunnel engine event loop is currently active.
    pub fn is_running(&self) -> bool {
        if let Ok(guard) = self.tunnel_handle.lock() {
            if let Some(ref h) = *guard {
                return h.is_running();
            }
        }
        false
    }

    /// Queues a packet from the system. False if the queue is full or closed.
    fn feed_packet(&self, packet: Vec<u8>) -> bool {
        self.controller
            .lock()
            .is_ok_and(|ctrl| ctrl.feed_inbound(packet).is_ok())
    }

    /// Takes the next packet for the system, if there is one.
    fn poll_inbound(&self, buf: &mut [u8]) -> Result<Option<usize>, YipError> {
        self.controller
            .lock()
            .map_err(|_| YipError::Io("packet queue lock".to_string()))?
            .poll_outbound(buf)
    }

    /// Stops the tunnel engine event loop and any active in-app proxy.
    pub fn stop(&self) {
        self.stop_proxy();
        if let Ok(guard) = self.tunnel_handle.lock() {
            if let Some(ref h) = *guard {
                h.stop();
            }
        }
    }

    /// Starts an in-app user-space SOCKS5/HTTP proxy forwarder.
    pub fn start_proxy(&self, port: u16) -> Result<(), YipError> {
        let rt_handle = get_or_init_tokio_handle()
            .map_err(|e| YipError::Io(format!("Failed to initialize Tokio runtime: {e}")))?;
        let _guard = rt_handle.enter();

        let (tx, rx) = std::sync::mpsc::channel();
        rt_handle.spawn(async move {
            let res = crate::mobile::proxy::UserSpaceProxy::start(port).await;
            let _ = tx.send(res);
        });

        let proxy = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .map_err(|e| YipError::Io(format!("proxy start timeout or channel closed: {e}")))?
            .map_err(|e| YipError::Io(format!("proxy start failed: {e}")))?;

        if let Ok(mut guard) = self.proxy.lock() {
            if let Some(existing) = guard.take() {
                existing.stop();
            }
            *guard = Some(std::sync::Arc::new(proxy));
        }
        Ok(())
    }

    /// Stops any active in-app proxy forwarder.
    pub fn stop_proxy(&self) {
        if let Ok(mut guard) = self.proxy.lock() {
            if let Some(existing) = guard.take() {
                existing.stop();
            }
        }
    }

    /// Returns whether the in-app proxy is active.
    pub fn is_proxy_running(&self) -> bool {
        if let Ok(guard) = self.proxy.lock() {
            if let Some(ref p) = *guard {
                return p.is_running();
            }
        }
        false
    }

    /// Returns a snapshot of tunnel performance and security metrics.
    pub fn stats(&self) -> MobileStats {
        if let Ok(guard) = self.tunnel_handle.lock() {
            if let Some(ref h) = *guard {
                return h.stats();
            }
        }
        MobileStats::default()
    }

    /// Parses a JSON array of hex node IDs and triggers rendezvous lookups.
    pub fn lookup_peers_json(&self, peer_ids_json: &str) -> Result<usize, YipError> {
        let ids: Vec<String> = serde_json::from_str(peer_ids_json)
            .map_err(|e| YipError::Io(format!("Invalid peer IDs JSON: {e}")))?;
        if let Ok(guard) = self.tunnel_handle.lock() {
            if let Some(ref h) = *guard {
                return Ok(h.lookup_peers_hex(&ids));
            }
        }
        Ok(0)
    }

    /// Tells the tunnel that the device changed networks or woke up.
    pub fn network_changed(&self) {
        if let Ok(guard) = self.tunnel_handle.lock() {
            if let Some(ref h) = *guard {
                h.network_changed();
            }
        }
    }

    /// Returns the local bound UDP address of the tunnel, if active.
    pub fn local_addr(&self) -> Option<std::net::SocketAddr> {
        if let Ok(guard) = self.tunnel_handle.lock() {
            if let Some(ref h) = *guard {
                return h.local_addr();
            }
        }
        None
    }
}

/// Why the last `yip_mobile_tunnel_create` failed.
static CREATE_ERROR: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn set_create_error(reason: String) {
    *CREATE_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = reason;
}

/// Why the last `yip_mobile_tunnel_create` returned NULL, or NULL if no reason
/// is known. Free it with `yip_mobile_tunnel_free_string`.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn yip_mobile_tunnel_create_error() -> *const std::os::raw::c_char {
    let reason = CREATE_ERROR
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    match std::ffi::CString::new(reason) {
        Ok(text) if !text.is_empty() => text.into_raw().cast_const(),
        _ => std::ptr::null(),
    }
}

/// Creates and initializes a mobile tunnel from a JSON configuration string.
/// Returns an opaque pointer to `YipMobileHandle`, or NULL on failure.
///
/// # Safety
/// If non-null, `config_json` must point to a valid null-terminated C string.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_create(
    config_json: *const std::os::raw::c_char,
) -> *mut YipMobileHandle {
    std::panic::catch_unwind(|| {
        set_create_error(String::new());
        if config_json.is_null() {
            return std::ptr::null_mut();
        }

        let c_str = match std::ffi::CStr::from_ptr(config_json).to_str() {
            Ok(s) => s.trim(),
            Err(_) => return std::ptr::null_mut(),
        };

        let parsed: MobileConfigPayload = if c_str.is_empty() {
            MobileConfigPayload {
                config: MobileConfig::default(),
                peers: Vec::new(),
                bind_addr: None,
            }
        } else {
            match serde_json::from_str(c_str) {
                Ok(p) => p,
                // Not serde's own text: that can quote a key.
                Err(_) => {
                    set_create_error("the configuration can't be read".into());
                    return std::ptr::null_mut();
                }
            }
        };

        match YipMobileTunnelWrapper::new_with_peers(
            parsed.config,
            parsed.peers,
            parsed.bind_addr.as_deref(),
        ) {
            Ok(handle) => handle,
            Err(e) => {
                set_create_error(e.to_string());
                std::ptr::null_mut()
            }
        }
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Starts or confirms running status of the mobile tunnel event loop.
/// Returns 0 on success, or -1 on failure.
///
/// # Safety
/// `handle` is never read through: one that was destroyed is refused.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_start(
    handle: *mut YipMobileHandle,
) -> std::os::raw::c_int {
    std::panic::catch_unwind(|| {
        let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) else {
            return -1;
        };
        if wrapper.is_running() {
            0
        } else {
            -1
        }
    })
    .unwrap_or(-1)
}

/// Injects an outbound raw IP packet from the OS into the tunnel.
/// Returns 0 on success, or -1 on error.
///
/// # Safety
/// `handle` is never read through: one that was destroyed is refused.
/// If non-null, `data` must point to a readable memory buffer of at least `len` bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_feed_packet(
    handle: *mut YipMobileHandle,
    data: *const u8,
    len: usize,
) -> std::os::raw::c_int {
    std::panic::catch_unwind(|| {
        if data.is_null() || len == 0 || len > 65535 {
            return -1;
        }
        let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) else {
            return -1;
        };
        let slice = std::slice::from_raw_parts(data, len);
        let packet = slice.to_vec();

        if wrapper.feed_packet(packet) {
            0
        } else {
            -1
        }
    })
    .unwrap_or(-1)
}

/// Polls for a decrypted inbound packet ready for injection into the OS TUN interface.
/// Returns number of bytes copied into `out_buf` (> 0), 0 if queue is empty, or -1 on error.
///
/// # Safety
/// `handle` is never read through: one that was destroyed is refused.
/// If non-null, `out_buf` must point to a writable memory buffer of at least `max_len` bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_poll_inbound(
    handle: *mut YipMobileHandle,
    out_buf: *mut u8,
    max_len: usize,
) -> std::os::raw::c_int {
    std::panic::catch_unwind(|| {
        if out_buf.is_null() || max_len == 0 {
            return -1;
        }
        let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) else {
            return -1;
        };
        let slice = std::slice::from_raw_parts_mut(out_buf, max_len);

        match wrapper.poll_inbound(slice) {
            Ok(n) => n.map_or(0, |n| n as std::os::raw::c_int),
            Err(_) => -1,
        }
    })
    .unwrap_or(-1)
}

/// Queries current tunnel metrics snapshot as a null-terminated JSON string.
/// The caller must free the returned string using `yip_mobile_tunnel_free_string`.
///
/// # Safety
/// `handle` is never read through: one that was destroyed is refused.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_get_stats(
    handle: *mut YipMobileHandle,
) -> *const std::os::raw::c_char {
    std::panic::catch_unwind(|| {
        let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) else {
            return std::ptr::null();
        };
        let stats = wrapper.stats();

        match serde_json::to_string(&stats) {
            Ok(json) => match std::ffi::CString::new(json) {
                Ok(c_str) => c_str.into_raw(),
                Err(_) => std::ptr::null(),
            },
            Err(_) => std::ptr::null(),
        }
    })
    .unwrap_or(std::ptr::null())
}

/// Frees a string previously allocated by `yip_mobile_tunnel_get_stats`.
///
/// # Safety
/// If non-null, `ptr` must point to a C string allocated by `yip_mobile_tunnel_get_stats` that has not yet been freed.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_free_string(ptr: *const std::os::raw::c_char) {
    let _ = std::panic::catch_unwind(|| {
        if !ptr.is_null() {
            let _ = std::ffi::CString::from_raw(ptr as *mut std::os::raw::c_char);
        }
    });
}

/// Tells the tunnel that the device changed networks or woke up: it opens a new
/// socket and contacts its relays and peers at once. Sessions stay.
///
/// # Safety
/// `handle` must come from `yip_mobile_tunnel_create`. NULL is ignored.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_network_changed(handle: *mut YipMobileHandle) {
    let _ = std::panic::catch_unwind(|| {
        if let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) {
            wrapper.network_changed();
        }
    });
}

/// Triggers rendezvous peer lookups for a JSON array of 32-char hex node IDs.
///
/// # Safety
/// If non-null, `peer_ids_json` must be a valid C string.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_lookup_peers(
    handle: *mut YipMobileHandle,
    peer_ids_json: *const std::os::raw::c_char,
) -> std::os::raw::c_int {
    std::panic::catch_unwind(|| {
        if peer_ids_json.is_null() {
            return -1;
        }
        let Ok(json_str) = std::ffi::CStr::from_ptr(peer_ids_json).to_str() else {
            return -1;
        };
        let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) else {
            return -1;
        };
        match wrapper.lookup_peers_json(json_str) {
            Ok(n) => n as std::os::raw::c_int,
            Err(_) => -1,
        }
    })
    .unwrap_or(-1)
}

/// Stops an active mobile tunnel session.
///
/// # Safety
/// `handle` is never read through: one that was destroyed is refused.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_stop(handle: *mut YipMobileHandle) {
    let _ = std::panic::catch_unwind(|| {
        if let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) {
            wrapper.stop();
        }
    });
}

/// Stops the mobile tunnel and frees all associated memory.
///
/// # Safety
/// `handle` is never read through: one that was destroyed is refused.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_destroy(handle: *mut YipMobileHandle) {
    let _ = std::panic::catch_unwind(|| {
        if let Some(wrapper) = TUNNELS.remove(handle.addr()) {
            wrapper.stop();
        }
    });
}

/// Starts an in-app user-space SOCKS5/HTTP proxy forwarder on 127.0.0.1:<port>.
///
/// # Safety
/// `handle` is never read through: one that was destroyed is refused.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_start_proxy(handle: *mut YipMobileHandle, port: u16) -> i32 {
    std::panic::catch_unwind(|| {
        let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) else {
            return -1;
        };
        match wrapper.start_proxy(port) {
            Ok(()) => 0,
            Err(_) => -2,
        }
    })
    .unwrap_or(-3)
}

/// Stops any active in-app user-space proxy forwarder.
///
/// # Safety
/// `handle` is never read through: one that was destroyed is refused.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_stop_proxy(handle: *mut YipMobileHandle) {
    let _ = std::panic::catch_unwind(|| {
        if let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) {
            wrapper.stop_proxy();
        }
    });
}

/// Checks if an in-app user-space proxy forwarder is currently running.
///
/// # Safety
/// `handle` is never read through: one that was destroyed is refused.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_is_proxy_running(handle: *mut YipMobileHandle) -> i32 {
    std::panic::catch_unwind(|| {
        let Some(wrapper) = YipMobileTunnelWrapper::from_handle(handle) else {
            return 0;
        };
        if wrapper.is_proxy_running() {
            1
        } else {
            0
        }
    })
    .unwrap_or(0)
}

/// Reads a non-null, valid UTF-8 C string into an owned `String`.
///
/// # Safety
/// If non-null, `ptr` must point to a valid NUL-terminated C string.
#[allow(unsafe_code)]
unsafe fn c_str_arg(ptr: *const std::os::raw::c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    std::ffi::CStr::from_ptr(ptr)
        .to_str()
        .ok()
        .map(str::to_owned)
}

/// Builds the signed JSON body for `POST https://yipmesh.tech/api/mesh/peers/register`
/// (the yip-www v2 contract: CA-issued `cert` plus an Ed25519 signature by the member
/// signing key over `yip-peer-register:<net>:<node>:<ip>:<timestamp_ms>`).
/// Returns NULL if any argument is NULL or not UTF-8, the cert is empty, or the key is
/// not 32 hex-encoded bytes. The caller MUST free the result with `yip_mobile_tunnel_free_string`.
///
/// # Safety
/// Every non-null pointer argument must point to a valid NUL-terminated C string.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_build_peer_register_body(
    network_id: *const std::os::raw::c_char,
    node_id: *const std::os::raw::c_char,
    overlay_ipv6: *const std::os::raw::c_char,
    cert_hex: *const std::os::raw::c_char,
    timestamp_ms: u64,
    member_sign_private_hex: *const std::os::raw::c_char,
) -> *const std::os::raw::c_char {
    std::panic::catch_unwind(|| {
        let (Some(net), Some(nid), Some(ip), Some(cert), Some(key)) = (
            c_str_arg(network_id),
            c_str_arg(node_id),
            c_str_arg(overlay_ipv6),
            c_str_arg(cert_hex),
            c_str_arg(member_sign_private_hex),
        ) else {
            return std::ptr::null();
        };
        match crate::mobile::rendezvous::build_cloud_peer_register_body(
            &net,
            &nid,
            &ip,
            &cert,
            timestamp_ms,
            &key,
        ) {
            Ok(body) => std::ffi::CString::new(body)
                .map(|c| c.into_raw() as *const std::os::raw::c_char)
                .unwrap_or(std::ptr::null()),
            Err(_) => std::ptr::null(),
        }
    })
    .unwrap_or(std::ptr::null())
}

/// Runs one key-backup request (#114): a JSON object with an `op` field, as
/// documented in [`crate::mobile::backup`]. Always returns a JSON reply
/// (`{"ok":true,"value":...}` or `{"ok":false,"error":"..."}`), or NULL only
/// if `request_json` is NULL or not UTF-8. The phrase is never stored. The
/// caller MUST free the result with `yip_mobile_tunnel_free_string`.
///
/// # Safety
/// If non-null, `request_json` must point to a valid NUL-terminated C string.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_key_backup(
    request_json: *const std::os::raw::c_char,
) -> *const std::os::raw::c_char {
    let Some(request) = c_str_arg(request_json) else {
        return std::ptr::null();
    };
    let request = zeroize::Zeroizing::new(request);
    let reply = crate::mobile::backup::key_backup_call(&request);
    std::ffi::CString::new(reply)
        .map(|c| c.into_raw() as *const std::os::raw::c_char)
        .unwrap_or(std::ptr::null())
}
