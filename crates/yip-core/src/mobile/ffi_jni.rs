#![allow(unsafe_code)]

//! JNI exports and bridge functions for Android `YipVpnService`.

use crate::mobile::channel::{EgressProtector, FdPacketChannel, PacketChannel};
use crate::mobile::engine::{MobileStats, MobileTunnelEngine, MobileTunnelHandle};
use crate::mobile::MobileConfig;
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
pub fn parse_config_json(json: &str) -> Result<MobileConfig, String> {
    serde_json::from_str(json).map_err(|e| format!("Failed to parse MobileConfig JSON: {e}"))
}

/// Serializes `MobileStats` into a JSON string.
pub fn serialize_stats_json(stats: &MobileStats) -> Result<String, String> {
    serde_json::to_string(stats).map_err(|e| format!("Failed to serialize MobileStats: {e}"))
}

/// Throws a Java exception on error.
pub fn throw_jni_exception(env: &mut jni::JNIEnv, message: &str) {
    if env
        .throw_new("java/lang/IllegalArgumentException", message)
        .is_err()
    {
        let _ = env.throw_new("java/lang/RuntimeException", message);
    }
}

/// Returns a Tokio runtime handle for background mobile tunnel workers.
pub fn get_or_init_tokio_handle() -> Result<tokio::runtime::Handle, std::io::Error> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        Ok(handle)
    } else {
        static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        let rt = RUNTIME.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("yip-tunnel-worker")
                .build()
                .expect("Failed to initialize Tokio runtime for mobile tunnel worker")
        });
        Ok(rt.handle().clone())
    }
}

/// Safely queries stats JSON from a raw tunnel handle pointer.
/// Returns Ok(None) if handle is 0 (null).
///
/// # Safety
/// If `handle` is non-zero, it must point to a valid `MobileTunnelHandle`.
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
pub unsafe fn stop_tunnel_handle(handle: jni::sys::jlong) -> bool {
    if handle == 0 {
        return false;
    }
    let boxed = Box::from_raw(handle as *mut MobileTunnelHandle);
    boxed.stop();
    true
}

/// JNI entrypoint to initialize and launch the mobile tunnel engine.
///
/// # Safety
/// The caller must provide a valid `JNIEnv` pointer, an open, readable/writable `tun_fd`
/// whose ownership is transferred to the Rust runtime, and valid Java object references.
#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_startTunnel(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    tun_fd: jni::sys::jint,
    config_json: jni::objects::JString,
    socket_protector: jni::objects::JObject,
) -> jni::sys::jlong {
    if let Err(e) = validate_tunnel_fd(tun_fd) {
        throw_jni_exception(&mut env, &e);
        return 0;
    }

    if config_json.as_raw().is_null() {
        throw_jni_exception(&mut env, "config_json must not be null");
        return 0;
    }

    let config_str: String = match env.get_string(&config_json) {
        Ok(s) => s.into(),
        Err(e) => {
            throw_jni_exception(&mut env, &format!("Failed to read config string: {e}"));
            return 0;
        }
    };

    let config = match parse_config_json(&config_str) {
        Ok(c) => c,
        Err(e) => {
            throw_jni_exception(&mut env, &e);
            return 0;
        }
    };

    let protector = if socket_protector.as_raw().is_null() {
        EgressProtector::new(None)
    } else {
        let jvm = match env.get_java_vm() {
            Ok(vm) => vm,
            Err(e) => {
                throw_jni_exception(&mut env, &format!("Failed to retrieve JavaVM: {e}"));
                return 0;
            }
        };

        let global_ref = match env.new_global_ref(socket_protector) {
            Ok(r) => r,
            Err(e) => {
                throw_jni_exception(
                    &mut env,
                    &format!("Failed to create global ref for socket protector: {e}"),
                );
                return 0;
            }
        };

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
    let channel: Box<dyn PacketChannel> = match FdPacketChannel::from_raw_fd(tun_fd) {
        Ok(ch) => Box::new(ch),
        Err(e) => {
            throw_jni_exception(&mut env, &format!("Failed to create FdPacketChannel: {e}"));
            return 0;
        }
    };

    #[cfg(not(unix))]
    {
        let _ = (tun_fd, protector, config);
        throw_jni_exception(
            &mut env,
            "TUN file descriptors are only supported on Unix targets",
        );
        return 0;
    }

    #[cfg(unix)]
    {
        let rt_handle = match get_or_init_tokio_handle() {
            Ok(h) => h,
            Err(e) => {
                throw_jni_exception(
                    &mut env,
                    &format!("Failed to initialize Tokio runtime: {e}"),
                );
                return 0;
            }
        };
        let _guard = rt_handle.enter();

        let engine = match MobileTunnelEngine::new(channel, protector, config, Vec::new()) {
            Ok(eng) => eng,
            Err(e) => {
                throw_jni_exception(
                    &mut env,
                    &format!("Failed to create MobileTunnelEngine: {e}"),
                );
                return 0;
            }
        };

        let handle = engine.start();
        Box::into_raw(Box::new(handle)) as jni::sys::jlong
    }
}

/// JNI entrypoint to shut down the mobile tunnel and release all resources.
///
/// # Safety
/// The `handle` must be 0 (no-op) or a valid, non-dangling pointer previously returned by
/// `Java_com_femboyisp_yip_YipVpnService_startTunnel` that has not already been stopped.
#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_stopTunnel(
    _env: jni::JNIEnv,
    _class: jni::objects::JClass,
    handle: jni::sys::jlong,
) {
    stop_tunnel_handle(handle);
}

/// JNI entrypoint to query real-time tunnel telemetry serialized as JSON.
///
/// # Safety
/// The `handle` must be 0 (returns empty string) or a valid, active pointer previously returned
/// by `Java_com_femboyisp_yip_YipVpnService_startTunnel`.
#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_getStatsJson(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    handle: jni::sys::jlong,
) -> jni::sys::jstring {
    match handle_to_stats_json(handle) {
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
    }
}
