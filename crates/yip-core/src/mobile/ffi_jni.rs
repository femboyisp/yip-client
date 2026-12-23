#![deny(unsafe_code)]

//! JNI exports and bridge functions for Android `YipVpnService`.

#[cfg(unix)]
use crate::mobile::channel::FdPacketChannel;
#[cfg(unix)]
use crate::mobile::channel::{EgressProtector, PacketChannel};
#[cfg(unix)]
use crate::mobile::engine::MobileTunnelEngine;
use crate::mobile::engine::{MobileStats, MobileTunnelHandle};
use crate::mobile::MobileConfig;
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
#[cfg(target_os = "android")]
use std::sync::Arc;

/// Validates that a file descriptor is non-negative.
pub fn validate_tunnel_fd(fd: jni::sys::jint) -> Result<i32, String> {
    if fd < 0 {
        Err(format!("Invalid tun_fd: {fd} (must be non-negative)"))
    } else {
        Ok(fd)
    }
}

/// Parses a JSON string into `MobileConfig`.
/// Exit route modes are coerced to `MeshOnly` (see `MobileConfig::without_exit_mode`).
pub fn parse_config_json(json: &str) -> Result<MobileConfig, String> {
    serde_json::from_str::<MobileConfig>(json)
        .map(MobileConfig::without_exit_mode)
        .map_err(|e| format!("Failed to parse MobileConfig JSON: {e}"))
}

/// Serializes `MobileStats` into a JSON string.
pub fn serialize_stats_json(stats: &MobileStats) -> Result<String, String> {
    serde_json::to_string(stats).map_err(|e| format!("Failed to serialize MobileStats: {e}"))
}

/// Throws a Java exception on error.
#[allow(unsafe_code)]
pub fn throw_jni_exception(env: &mut jni::JNIEnv, message: &str) {
    #[cfg(target_os = "android")]
    {
        if env
            .throw_new("java/lang/IllegalArgumentException", message)
            .is_err()
        {
            let _ = env.throw_new("java/lang/RuntimeException", message);
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = env;
        let _ = message;
    }
}

/// Lazily initializes a shared multi-threaded Tokio runtime for the mobile tunnel worker.
pub fn get_or_init_tokio_handle() -> Result<tokio::runtime::Handle, std::io::Error> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        Ok(handle)
    } else {
        static RUNTIME: std::sync::OnceLock<Result<tokio::runtime::Runtime, std::io::Error>> =
            std::sync::OnceLock::new();
        let rt_res = RUNTIME.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("yip-tunnel-worker")
                .build()
        });
        match rt_res {
            Ok(rt) => Ok(rt.handle().clone()),
            Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
        }
    }
}

/// Safely queries stats JSON from a raw tunnel handle pointer.
/// Returns Ok(None) if handle is 0 (null).
///
/// # Safety
/// If `handle` is non-zero, it must point to a valid `MobileTunnelHandle`.
#[allow(unsafe_code)]
pub unsafe fn handle_to_stats_json(handle: jni::sys::jlong) -> Result<Option<String>, String> {
    if handle == 0 {
        return Ok(None);
    }
    let handle_ref = &*(handle as *const MobileTunnelHandle);
    let stats = handle_ref.stats();
    serialize_stats_json(&stats).map(Some)
}

/// Safely stops and frees a raw tunnel handle pointer.
/// Returns false if handle is 0 (null), true if stopped and freed.
///
/// # Safety
/// If `handle` is non-zero, it must have been allocated via `Box::into_raw` for `MobileTunnelHandle`
/// and not previously freed.
#[allow(unsafe_code)]
pub unsafe fn stop_tunnel_handle(handle: jni::sys::jlong) -> bool {
    if handle == 0 {
        return false;
    }
    let boxed = Box::from_raw(handle as *mut MobileTunnelHandle);
    boxed.stop();
    true
}

/// Launches the mobile tunnel from an open file descriptor.
///
/// Takes ownership of `tun_fd`, ensures the Tokio runtime reactor context is entered,
/// registers the descriptor into `FdPacketChannel`, constructs `MobileTunnelEngine`,
/// and starts the asynchronous packet loop.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn launch_tunnel_from_fd(
    tun_fd: i32,
    config: MobileConfig,
    protector: EgressProtector,
) -> Result<MobileTunnelHandle, crate::errors::YipError> {
    use crate::errors::YipError;
    let raw_fd = validate_tunnel_fd(tun_fd).map_err(YipError::Io)?;
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let rt_handle = get_or_init_tokio_handle()
        .map_err(|e| YipError::Io(format!("Failed to initialize Tokio runtime: {e}")))?;
    let _guard = rt_handle.enter();

    let channel: Box<dyn PacketChannel> = Box::new(FdPacketChannel::from_owned_fd(owned_fd)?);
    let engine = MobileTunnelEngine::new(channel, protector, config, Vec::new())?;

    Ok(engine.start())
}

/// Internal helper for starting the tunnel with full RAII descriptor cleanup.
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
unsafe fn start_tunnel_inner(
    env: &mut jni::JNIEnv,
    tun_fd: jni::sys::jint,
    config_json: jni::objects::JString,
    socket_protector: jni::objects::JObject,
) -> Result<jni::sys::jlong, String> {
    if config_json.as_raw().is_null() {
        return Err("config_json must not be null".to_string());
    }

    let config_str: String = env
        .get_string(&config_json)
        .map_err(|e| format!("Failed to read config string: {e}"))?
        .into();

    let config = parse_config_json(&config_str)?;

    let protector = if socket_protector.as_raw().is_null() {
        EgressProtector::new(None)
    } else {
        let jvm = env
            .get_java_vm()
            .map_err(|e| format!("Failed to retrieve JavaVM: {e}"))?;

        let global_ref = env
            .new_global_ref(socket_protector)
            .map_err(|e| format!("Failed to create global ref for socket protector: {e}"))?;

        let callback = Arc::new(move |fd: i32| -> bool {
            let mut attached_env = match jvm.attach_current_thread() {
                Ok(env) => env,
                Err(_) => return false,
            };

            let res = match attached_env.call_method(
                &global_ref,
                "protectSocket",
                "(I)Z",
                &[jni::objects::JValue::Int(fd)],
            ) {
                Ok(val) => val.z(),
                Err(_) => {
                    let _ = attached_env.exception_clear();
                    match attached_env.call_method(
                        &global_ref,
                        "protect",
                        "(I)Z",
                        &[jni::objects::JValue::Int(fd)],
                    ) {
                        Ok(val) => val.z(),
                        Err(_) => {
                            let _ = attached_env.exception_clear();
                            Err(jni::errors::Error::JavaException)
                        }
                    }
                }
            };

            res.unwrap_or(false)
        });

        EgressProtector::new(Some(callback))
    };

    #[cfg(unix)]
    {
        let handle = launch_tunnel_from_fd(tun_fd, config, protector)
            .map_err(|e| format!("Failed to launch tunnel: {e}"))?;
        Ok(Box::into_raw(Box::new(handle)) as jni::sys::jlong)
    }

    #[cfg(not(unix))]
    {
        let _ = tun_fd;
        let _ = config;
        let _ = protector;
        Err("TUN file descriptors are only supported on Unix targets".to_string())
    }
}

/// JNI entrypoint to initialize and launch the mobile tunnel engine.
///
/// # Safety
/// The caller must provide a valid `JNIEnv` pointer, an open, readable/writable `tun_fd`
/// whose ownership is transferred to the Rust runtime, and valid Java object references.
#[no_mangle]
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_startTunnel(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    tun_fd: jni::sys::jint,
    config_json: jni::objects::JString,
    socket_protector: jni::objects::JObject,
) -> jni::sys::jlong {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        start_tunnel_inner(&mut env, tun_fd, config_json, socket_protector)
    }));

    match result {
        Ok(Ok(handle)) => handle,
        Ok(Err(err_msg)) => {
            throw_jni_exception(&mut env, &err_msg);
            0
        }
        Err(_) => {
            throw_jni_exception(&mut env, "Panic occurred in startTunnel native method");
            0
        }
    }
}

/// JNI entrypoint to shut down the mobile tunnel and release all resources.
///
/// # Safety
/// The `handle` must be 0 (no-op) or a valid, non-dangling pointer previously returned by
/// `Java_com_femboyisp_yip_YipVpnService_startTunnel` that has not already been stopped.
#[no_mangle]
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_stopTunnel(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    handle: jni::sys::jlong,
) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        stop_tunnel_handle(handle);
    }));

    if result.is_err() {
        throw_jni_exception(&mut env, "Panic occurred in stopTunnel native method");
    }
}

/// JNI entrypoint to query real-time tunnel telemetry serialized as JSON.
///
/// # Safety
/// The `handle` must be 0 (returns empty string) or a valid, active pointer previously returned
/// by `Java_com_femboyisp_yip_YipVpnService_startTunnel`.
#[no_mangle]
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_getStatsJson(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    handle: jni::sys::jlong,
) -> jni::sys::jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || match handle_to_stats_json(handle) {
            Ok(Some(json)) => match env.new_string(json) {
                Ok(s) => s.into_raw(),
                Err(e) => {
                    throw_jni_exception(&mut env, &format!("Failed to create JNI string: {e}"));
                    std::ptr::null_mut()
                }
            },
            Ok(None) => match env.new_string("") {
                Ok(s) => s.into_raw(),
                Err(_) => std::ptr::null_mut(),
            },
            Err(e) => {
                throw_jni_exception(&mut env, &e);
                std::ptr::null_mut()
            }
        },
    ));

    result.unwrap_or_else(|_| {
        throw_jni_exception(&mut env, "Panic occurred in getStatsJson native method");
        std::ptr::null_mut()
    })
}

/// JNI entrypoint to trigger rendezvous peer lookups for a JSON array of hex node IDs.
///
/// # Safety
/// If non-zero, `handle` must point to a valid `MobileTunnelHandle`.
#[no_mangle]
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_lookupPeers(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    handle: jni::sys::jlong,
    peer_ids_json: jni::objects::JString,
) -> jni::sys::jint {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle == 0 || peer_ids_json.as_raw().is_null() {
            return -1;
        }
        let json_str: String = match env.get_string(&peer_ids_json) {
            Ok(s) => s.into(),
            Err(_) => return -1,
        };
        let ids: Vec<String> = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(_) => return -1,
        };
        let handle_ref = &*(handle as *const MobileTunnelHandle);
        handle_ref.lookup_peers_hex(&ids) as jni::sys::jint
    }));

    result.unwrap_or(-1)
}

/// JNI entrypoint to parse and validate an invitation QR ticket string.
///
/// # Safety
/// The caller must provide a valid `JNIEnv` pointer and a valid Java string reference.
#[no_mangle]
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
pub unsafe extern "C" fn Java_com_femboyisp_yip_qr_QrParser_parseTicket(
    mut env: jni::JNIEnv,
    _this: jni::objects::JObject,
    ticket_jstr: jni::objects::JString,
) -> jni::sys::jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ticket_jstr.as_raw().is_null() {
            let err_json =
                serde_json::json!({ "error": "ticket_jstr must not be null" }).to_string();
            return match env.new_string(err_json) {
                Ok(jstr) => jstr.into_raw(),
                Err(_) => std::ptr::null_mut(),
            };
        }

        let ticket_str: String = match env.get_string(&ticket_jstr) {
            Ok(s) => s.into(),
            Err(e) => {
                let err_json =
                    serde_json::json!({ "error": format!("Failed to read ticket string: {e}") })
                        .to_string();
                return match env.new_string(err_json) {
                    Ok(jstr) => jstr.into_raw(),
                    Err(_) => std::ptr::null_mut(),
                };
            }
        };

        // Decode and validate ticket payload with robust JSON escaping
        let profile_json = match crate::mobile::parse_mobile_ticket(&ticket_str) {
            Ok(json) => json,
            Err(e) => serde_json::json!({ "error": e }).to_string(),
        };

        match env.new_string(profile_json) {
            Ok(jstr) => jstr.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }));

    result.unwrap_or_else(|_| {
        throw_jni_exception(&mut env, "Panic occurred in parseTicket native method");
        std::ptr::null_mut()
    })
}

/// JNI binding for KeystoreVault.generateMnemonic
///
/// # Safety
/// Standard JNI invocation contract; `env` must be a valid pointer to `JNIEnv`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn Java_com_femboyisp_yip_security_KeystoreVault_generateMnemonic(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
) -> jni::sys::jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let phrase = match crate::mnemonic::generate_node_mnemonic_full(None) {
            Ok(res) => res.phrase,
            Err(_) => String::new(),
        };
        match env.new_string(phrase) {
            Ok(jstr) => jstr.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }));

    result.unwrap_or_else(|_| {
        throw_jni_exception(&mut env, "Panic occurred in generateMnemonic native method");
        std::ptr::null_mut()
    })
}

/// JNI binding for KeystoreVault.keyBackupCall (#114): one key-backup
/// request as JSON, see [`crate::mobile::backup`]. Returns the JSON reply.
///
/// # Safety
/// Standard JNI invocation contract; `env` must be a valid pointer to `JNIEnv`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn Java_com_femboyisp_yip_security_KeystoreVault_keyBackupCall(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    request_jstr: jni::objects::JString,
) -> jni::sys::jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let request: zeroize::Zeroizing<String> = match env.get_string(&request_jstr) {
            Ok(s) => zeroize::Zeroizing::new(s.into()),
            Err(_) => zeroize::Zeroizing::new(String::new()),
        };
        let reply = crate::mobile::backup::key_backup_call(&request);
        match env.new_string(reply) {
            Ok(jstr) => jstr.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }));

    result.unwrap_or_else(|_| {
        throw_jni_exception(&mut env, "Panic occurred in keyBackupCall native method");
        std::ptr::null_mut()
    })
}

/// JNI entrypoint to build a signed JSON request body for `POST /api/mesh/peers/register`.
///
/// # Safety
/// The caller must provide a valid `JNIEnv` pointer and valid Java string references.
#[no_mangle]
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_buildSignedPeerRegisterBody(
    mut env: jni::JNIEnv,
    _this: jni::objects::JObject,
    network_id_jstr: jni::objects::JString,
    node_id_jstr: jni::objects::JString,
    overlay_ipv6_jstr: jni::objects::JString,
    cert_jstr: jni::objects::JString,
    timestamp_ms: jni::sys::jlong,
    member_sign_private_jstr: jni::objects::JString,
) -> jni::sys::jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let read_str = |env: &mut jni::JNIEnv, s: &jni::objects::JString| -> Option<String> {
            if s.as_raw().is_null() {
                return None;
            }
            env.get_string(s).ok().map(Into::into)
        };

        let (Some(net), Some(nid), Some(ip), Some(cert), Some(priv_hex)) = (
            read_str(&mut env, &network_id_jstr),
            read_str(&mut env, &node_id_jstr),
            read_str(&mut env, &overlay_ipv6_jstr),
            read_str(&mut env, &cert_jstr),
            read_str(&mut env, &member_sign_private_jstr),
        ) else {
            return env
                .new_string("")
                .map(|j| j.into_raw())
                .unwrap_or(std::ptr::null_mut());
        };

        let ts = if timestamp_ms >= 0 {
            timestamp_ms as u64
        } else {
            0
        };
        let body = crate::mobile::rendezvous::build_cloud_peer_register_body(
            &net, &nid, &ip, &cert, ts, &priv_hex,
        )
        .unwrap_or_default();

        env.new_string(body)
            .map(|j| j.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }));

    result.unwrap_or_else(|_| {
        throw_jni_exception(
            &mut env,
            "Panic occurred in buildSignedPeerRegisterBody native method",
        );
        std::ptr::null_mut()
    })
}

/// JNI entrypoint to sign a `GET /api/mesh/peers` request.
///
/// # Safety
/// The caller must provide a valid `JNIEnv` pointer and valid Java string references.
#[no_mangle]
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_signPeerListQuery(
    mut env: jni::JNIEnv,
    _this: jni::objects::JObject,
    network_id_jstr: jni::objects::JString,
    timestamp_ms: jni::sys::jlong,
    member_sign_private_jstr: jni::objects::JString,
) -> jni::sys::jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if network_id_jstr.as_raw().is_null() || member_sign_private_jstr.as_raw().is_null() {
            return env
                .new_string("")
                .map(|j| j.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
        let Ok(net) = env.get_string(&network_id_jstr).map(String::from) else {
            return env
                .new_string("")
                .map(|j| j.into_raw())
                .unwrap_or(std::ptr::null_mut());
        };
        let Ok(priv_hex) = env.get_string(&member_sign_private_jstr).map(String::from) else {
            return env
                .new_string("")
                .map(|j| j.into_raw())
                .unwrap_or(std::ptr::null_mut());
        };
        let ts = if timestamp_ms >= 0 {
            timestamp_ms as u64
        } else {
            0
        };
        let sig = crate::mobile::rendezvous::sign_cloud_peer_list(&net, ts, &priv_hex)
            .unwrap_or_default();

        env.new_string(sig)
            .map(|j| j.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }));

    result.unwrap_or_else(|_| {
        throw_jni_exception(
            &mut env,
            "Panic occurred in signPeerListQuery native method",
        );
        std::ptr::null_mut()
    })
}
