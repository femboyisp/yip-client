#![deny(unsafe_code)]

//! Universal C-ABI exports for mobile VPN tunnel integrations (e.g. Apple NetworkExtension).

use crate::errors::YipError;
use crate::mobile::channel::{BufferPacketChannel, BufferPacketController, EgressProtector};
use crate::mobile::engine::{MobilePeer, MobileStats, MobileTunnelEngine, MobileTunnelHandle};
use crate::mobile::ffi_jni::get_or_init_tokio_handle;
use crate::mobile::MobileConfig;

/// Default MTU for iOS NetworkExtension tunnels to prevent fragmentation on cellular networks.
pub const DEFAULT_IOS_MTU: u16 = 1380;

/// Opaque C handle representing a mobile tunnel session.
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
        let wrapper = Box::new(Self {
            tunnel_handle: std::sync::Mutex::new(Some(tunnel_handle)),
            controller: std::sync::Mutex::new(controller),
            proxy: std::sync::Mutex::new(None),
        });

        #[allow(unsafe_code)]
        Ok(Box::into_raw(wrapper) as *mut YipMobileHandle)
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
                Err(_) => return std::ptr::null_mut(),
            }
        };

        match YipMobileTunnelWrapper::new_with_peers(
            parsed.config,
            parsed.peers,
            parsed.bind_addr.as_deref(),
        ) {
            Ok(handle) => handle,
            Err(_) => std::ptr::null_mut(),
        }
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Starts or confirms running status of the mobile tunnel event loop.
/// Returns 0 on success, or -1 on failure.
///
/// # Safety
/// If non-null, `handle` must point to a valid `YipMobileHandle` previously returned by `yip_mobile_tunnel_create`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_start(
    handle: *mut YipMobileHandle,
) -> std::os::raw::c_int {
    std::panic::catch_unwind(|| {
        if handle.is_null() {
            return -1;
        }
        let wrapper = &*(handle as *const YipMobileTunnelWrapper);
        match wrapper.tunnel_handle.lock() {
            Ok(guard) => {
                if let Some(ref h) = *guard {
                    if h.is_running() {
                        0
                    } else {
                        -1
                    }
                } else {
                    -1
                }
            }
            Err(_) => -1,
        }
    })
    .unwrap_or(-1)
}

/// Injects an outbound raw IP packet from the OS into the tunnel.
/// Returns 0 on success, or -1 on error.
///
/// # Safety
/// If non-null, `handle` must point to a valid `YipMobileHandle`.
/// If non-null, `data` must point to a readable memory buffer of at least `len` bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_feed_packet(
    handle: *mut YipMobileHandle,
    data: *const u8,
    len: usize,
) -> std::os::raw::c_int {
    std::panic::catch_unwind(|| {
        if handle.is_null() || data.is_null() || len == 0 || len > 65535 {
            return -1;
        }
        let wrapper = &*(handle as *const YipMobileTunnelWrapper);
        let slice = std::slice::from_raw_parts(data, len);
        let packet = slice.to_vec();

        match wrapper.controller.lock() {
            Ok(ctrl) => {
                if ctrl.feed_inbound(packet).is_ok() {
                    0
                } else {
                    -1
                }
            }
            Err(_) => -1,
        }
    })
    .unwrap_or(-1)
}

/// Polls for a decrypted inbound packet ready for injection into the OS TUN interface.
/// Returns number of bytes copied into `out_buf` (> 0), 0 if queue is empty, or -1 on error.
///
/// # Safety
/// If non-null, `handle` must point to a valid `YipMobileHandle`.
/// If non-null, `out_buf` must point to a writable memory buffer of at least `max_len` bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_poll_inbound(
    handle: *mut YipMobileHandle,
    out_buf: *mut u8,
    max_len: usize,
) -> std::os::raw::c_int {
    std::panic::catch_unwind(|| {
        if handle.is_null() || out_buf.is_null() || max_len == 0 {
            return -1;
        }
        let wrapper = &*(handle as *const YipMobileTunnelWrapper);
        let slice = std::slice::from_raw_parts_mut(out_buf, max_len);

        match wrapper.controller.lock() {
            Ok(mut ctrl) => match ctrl.poll_outbound(slice) {
                Ok(Some(n)) => n as std::os::raw::c_int,
                Ok(None) => 0,
                Err(_) => -1,
            },
            Err(_) => -1,
        }
    })
    .unwrap_or(-1)
}

/// Queries current tunnel metrics snapshot as a null-terminated JSON string.
/// The caller must free the returned string using `yip_mobile_tunnel_free_string`.
///
/// # Safety
/// If non-null, `handle` must point to a valid `YipMobileHandle`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_get_stats(
    handle: *mut YipMobileHandle,
) -> *const std::os::raw::c_char {
    std::panic::catch_unwind(|| {
        if handle.is_null() {
            return std::ptr::null();
        }
        let wrapper = &*(handle as *const YipMobileTunnelWrapper);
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

/// Triggers rendezvous peer lookups for a JSON array of 32-char hex node IDs.
///
/// # Safety
/// If non-null, `handle` must point to a valid `YipMobileHandle` and `peer_ids_json` must be a valid C string.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_lookup_peers(
    handle: *mut YipMobileHandle,
    peer_ids_json: *const std::os::raw::c_char,
) -> std::os::raw::c_int {
    std::panic::catch_unwind(|| {
        if handle.is_null() || peer_ids_json.is_null() {
            return -1;
        }
        let Ok(json_str) = std::ffi::CStr::from_ptr(peer_ids_json).to_str() else {
            return -1;
        };
        let wrapper = &*(handle as *const YipMobileTunnelWrapper);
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
/// If non-null, `handle` must point to a valid `YipMobileHandle`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_stop(handle: *mut YipMobileHandle) {
    let _ = std::panic::catch_unwind(|| {
        if !handle.is_null() {
            let wrapper = &*(handle as *const YipMobileTunnelWrapper);
            wrapper.stop();
        }
    });
}

/// Stops the mobile tunnel and frees all associated memory.
///
/// # Safety
/// If non-null, `handle` must point to a valid `YipMobileHandle` allocated by `yip_mobile_tunnel_create` that has not yet been destroyed.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_tunnel_destroy(handle: *mut YipMobileHandle) {
    let _ = std::panic::catch_unwind(|| {
        if !handle.is_null() {
            let boxed = Box::from_raw(handle as *mut YipMobileTunnelWrapper);
            boxed.stop();
            drop(boxed);
        }
    });
}

/// Starts an in-app user-space SOCKS5/HTTP proxy forwarder on 127.0.0.1:<port>.
///
/// # Safety
/// If non-null, `handle` must point to a valid `YipMobileHandle`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_start_proxy(handle: *mut YipMobileHandle, port: u16) -> i32 {
    std::panic::catch_unwind(|| {
        if handle.is_null() {
            return -1;
        }
        let wrapper = &*(handle as *const YipMobileTunnelWrapper);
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
/// If non-null, `handle` must point to a valid `YipMobileHandle`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_stop_proxy(handle: *mut YipMobileHandle) {
    let _ = std::panic::catch_unwind(|| {
        if !handle.is_null() {
            let wrapper = &*(handle as *const YipMobileTunnelWrapper);
            wrapper.stop_proxy();
        }
    });
}

/// Checks if an in-app user-space proxy forwarder is currently running.
///
/// # Safety
/// If non-null, `handle` must point to a valid `YipMobileHandle`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_is_proxy_running(handle: *mut YipMobileHandle) -> i32 {
    std::panic::catch_unwind(|| {
        if handle.is_null() {
            return 0;
        }
        let wrapper = &*(handle as *const YipMobileTunnelWrapper);
        if wrapper.is_proxy_running() {
            1
        } else {
            0
        }
    })
    .unwrap_or(0)
}

/// Generates a cryptographically secure 24-word BIP-39 mnemonic phrase and deterministic
/// node identity credentials as a JSON string.
/// The caller MUST free the returned pointer using `yip_mobile_tunnel_free_string`.
///
/// # Safety
/// The returned pointer is dynamically allocated C string and must be freed by `yip_mobile_tunnel_free_string`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn yip_mobile_generate_mnemonic() -> *const std::os::raw::c_char {
    std::panic::catch_unwind(
        || match crate::mnemonic::generate_node_mnemonic_full(None) {
            Ok(res) => match serde_json::to_string(&res) {
                Ok(json) => match std::ffi::CString::new(json) {
                    Ok(c_str) => c_str.into_raw(),
                    Err(_) => std::ptr::null(),
                },
                Err(_) => std::ptr::null(),
            },
            Err(_) => std::ptr::null(),
        },
    )
    .unwrap_or(std::ptr::null())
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
