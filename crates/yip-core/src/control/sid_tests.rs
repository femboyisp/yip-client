//! Who may serve yipd's named pipe on Windows: the decision (pure, tested
//! everywhere) and, on Windows, a live pipe.

use super::*;
use std::path::Path;

const PIPE: &str = r"\\.\pipe\yipd";
const SOMEONE: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

fn server(owner: &str, user: Result<&str, Option<&str>>, pids: (u32, u32)) -> PipeServer {
    PipeServer {
        owner_sid: Ok(owner.into()),
        pid_before: Ok(pids.0),
        pid_after: Ok(pids.1),
        user_sid: user.map(str::to_string).map_err(|e| e.map(str::to_string)),
    }
}

fn reason(r: Result<(), ControlError>) -> String {
    match r.unwrap_err() {
        ControlError::Untrusted { reason, path } => {
            assert_eq!(path, PIPE);
            reason
        }
        other => panic!("{other:?}"),
    }
}

fn check(trust: &DaemonTrust, s: &PipeServer) -> Result<(), ControlError> {
    trust.check_pipe(Path::new(PIPE), s)
}

#[test]
fn a_pipe_owned_and_served_by_yipd_is_trusted() {
    let t = DaemonTrust::root_only();
    // LocalSystem's objects are owned by Administrators by default.
    for owner in [ADMINISTRATORS_SID, LOCAL_SYSTEM_SID, YIPD_SERVICE_SID] {
        assert!(check(&t, &server(owner, Ok(LOCAL_SYSTEM_SID), (7, 7))).is_ok());
    }
    assert!(check(&t, &server(YIPD_SERVICE_SID, Ok(YIPD_SERVICE_SID), (7, 7))).is_ok());
    // Windows may print SIDs in either case.
    assert!(check(&t, &server(ADMINISTRATORS_SID, Ok("s-1-5-18"), (7, 7))).is_ok());
    // Administrators may own the pipe but is not a trusted server user.
    assert!(!t.admits_sid(ADMINISTRATORS_SID));
    assert!(t.admits_pipe_owner(ADMINISTRATORS_SID));
    assert_eq!(t.sids(), [LOCAL_SYSTEM_SID, YIPD_SERVICE_SID]);
}

/// An unelevated user may not open a LocalSystem service's token
/// (`ERROR_ACCESS_DENIED`): an owner no administrator can fake
/// (LocalSystem, `NT SERVICE\yipd`) stands alone, so the app can still
/// connect to the stock yipd.
#[test]
fn an_unreadable_token_leaves_an_unfakeable_owner() {
    let t = DaemonTrust::root_only();
    for owner in [LOCAL_SYSTEM_SID, YIPD_SERVICE_SID, "s-1-5-18"] {
        // PIDs are not compared when the token was not read.
        assert!(
            check(&t, &server(owner, Err(None), (7, 0))).is_ok(),
            "{owner}"
        );
    }
    // Any other failure to read it is refused.
    let r = reason(check(
        &t,
        &server(LOCAL_SYSTEM_SID, Err(Some("OpenProcess: boom")), (7, 7)),
    ));
    assert!(r.contains("boom"), "{r}");
}

/// Any elevated process can make a pipe owned by Administrators, and an
/// unelevated client cannot read its token: that is refused. With a
/// readable token, the user must be trusted.
#[test]
fn an_administrators_owned_pipe_needs_a_readable_trusted_token() {
    let t = DaemonTrust::root_only();
    let r = reason(check(&t, &server(ADMINISTRATORS_SID, Err(None), (7, 7))));
    assert!(r.contains("any elevated process"), "{r}");
    // A configured SID as owner does not stand alone either.
    let mine = DaemonTrust::from_env_values(None, Some(SOMEONE));
    assert!(check(&mine, &server(SOMEONE, Err(None), (7, 7))).is_err());
    // Readable: an administrator's own user is not yipd...
    let r = reason(check(&t, &server(ADMINISTRATORS_SID, Ok(SOMEONE), (7, 7))));
    assert!(r.contains("runs as") && r.contains(SOMEONE), "{r}");
    // ...unless YIP_DAEMON_SID names it.
    assert!(check(&mine, &server(ADMINISTRATORS_SID, Ok(SOMEONE), (7, 7))).is_ok());
    // LocalSystem behind an Administrators-owned pipe is yipd.
    assert!(check(
        &t,
        &server(ADMINISTRATORS_SID, Ok(LOCAL_SYSTEM_SID), (7, 7))
    )
    .is_ok());
    assert!(DaemonTrust::owner_suffices(LOCAL_SYSTEM_SID));
    assert!(DaemonTrust::owner_suffices(YIPD_SERVICE_SID));
    assert!(!DaemonTrust::owner_suffices(ADMINISTRATORS_SID));
}

#[test]
fn a_pipe_owned_by_another_user_is_refused() {
    let t = DaemonTrust::root_only();
    let r = reason(check(&t, &server(SOMEONE, Ok(SOMEONE), (7, 7))));
    assert!(r.contains("owned by") && r.contains(SOMEONE), "{r}");
    // Even when its token cannot be read.
    assert!(check(&t, &server(SOMEONE, Err(None), (7, 7))).is_err());
    // Administrators, LocalService: neither may own it.
    for owner in ["S-1-5-19", "S-1-1-0"] {
        assert!(check(&t, &server(owner, Ok(LOCAL_SYSTEM_SID), (7, 7))).is_err());
    }
    let mut s = server(ADMINISTRATORS_SID, Ok(LOCAL_SYSTEM_SID), (7, 7));
    s.owner_sid = Err("GetSecurityInfo: access denied".into());
    let r = reason(check(&t, &s));
    assert!(r.contains("owner") && r.contains("access denied"), "{r}");
    let err = check(&t, &server(SOMEONE, Ok(SOMEONE), (7, 7))).unwrap_err();
    assert!(err.to_string().contains("impersonating yipd"), "{err}");
}

#[test]
fn a_trusted_owner_with_an_untrusted_server_user_is_refused() {
    let t = DaemonTrust::root_only();
    // An ordinary user, Administrators, and LocalService.
    for sid in [SOMEONE, ADMINISTRATORS_SID, "S-1-5-19"] {
        let r = reason(check(&t, &server(ADMINISTRATORS_SID, Ok(sid), (7, 7))));
        assert!(r.contains("runs as") && r.contains(sid), "{r}");
        assert!(r.contains(LOCAL_SYSTEM_SID), "{r}");
    }
}

/// A token that was read must belong to the PID read before it.
#[test]
fn a_server_pid_that_changes_is_refused() {
    let t = DaemonTrust::root_only();
    let r = reason(check(
        &t,
        &server(ADMINISTRATORS_SID, Ok(LOCAL_SYSTEM_SID), (7, 8)),
    ));
    assert!(r.contains("pid 7, then 8"), "{r}");
    let mut s = server(ADMINISTRATORS_SID, Ok(LOCAL_SYSTEM_SID), (7, 7));
    s.pid_after = Err("GetNamedPipeServerProcessId: broken pipe".into());
    assert!(reason(check(&t, &s)).contains("broken pipe"));
    let mut s = server(ADMINISTRATORS_SID, Ok(LOCAL_SYSTEM_SID), (7, 7));
    s.pid_before = Err("no pid".into());
    assert!(reason(check(&t, &s)).contains("no pid"));
}

#[test]
fn a_configured_sid_is_trusted() {
    let t = DaemonTrust::from_env_values(None, Some(&format!(" {SOMEONE} ")));
    assert!(t.admits_sid(SOMEONE));
    assert!(check(&t, &server(SOMEONE, Ok(SOMEONE), (1, 1))).is_ok());
    assert_eq!(t.clone().with_sid(SOMEONE).sids().len(), 3);
    for junk in [None, Some(""), Some("alice"), Some("1001")] {
        assert_eq!(
            DaemonTrust::from_env_values(None, junk),
            DaemonTrust::root_only(),
            "{junk:?}"
        );
    }
}

/// SHA-1 (FIPS 180-4), only to derive the service SID below.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// A virtual service account's SID: `S-1-5-80-` and the SHA-1 of the
/// upper-cased UTF-16LE service name, as five little-endian `u32`s.
fn service_sid(name: &str) -> String {
    let utf16: Vec<u8> = name
        .to_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let d = sha1(&utf16);
    let parts: Vec<String> = d
        .chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()).to_string())
        .collect();
    format!("S-1-5-80-{}", parts.join("-"))
}

#[test]
fn the_service_sid_is_derived_from_the_name() {
    assert_eq!(
        hex(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d",
        "sha1 itself"
    );
    // The derivation gives TrustedInstaller's well-known SID...
    assert_eq!(
        service_sid("TrustedInstaller"),
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    );
    // ...and the constant is `NT SERVICE\yipd`'s.
    assert_eq!(service_sid("yipd"), YIPD_SERVICE_SID);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A pipe this test serves is owned by, and served as, the test's user
/// (or Administrators when elevated): not trusted by default, trusted
/// once that user's SID is configured. Our own token is always readable.
#[cfg(windows)]
#[tokio::test]
async fn a_live_pipe_reports_its_owner_and_server() {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    let name = format!(r"\\.\pipe\yip-trust-test-{}", std::process::id());
    let _server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .unwrap();
    let client = ClientOptions::new().open(&name).unwrap();
    let info = super::trust::pipe_server(&client);
    let user = info.user_sid.clone().unwrap();
    assert!(user.starts_with("S-1-"), "{user}");
    let owner = info.owner_sid.clone().unwrap();
    assert!(owner.starts_with("S-1-"), "{owner}");
    assert_eq!(info.pid_before, Ok(std::process::id()));
    assert_eq!(info.pid_after, Ok(std::process::id()));
    let p = Path::new(&name);
    // CI may run as SYSTEM; otherwise our own user is refused.
    assert_eq!(
        DaemonTrust::root_only().check_pipe(p, &info).is_ok(),
        user == LOCAL_SYSTEM_SID
    );
    let mine = DaemonTrust::root_only().with_sid(&user);
    assert!(mine.admits_pipe_owner(&owner), "owner {owner}, user {user}");
    assert!(mine.check_pipe(p, &info).is_ok());
}

/// yipd's pipe DACL grants clients exactly `0x12019b`: everything a
/// client needs, but not `FILE_CREATE_PIPE_INSTANCE`, so no client can add
/// an instance of yipd's pipe and answer yipd's clients itself. On a pipe
/// granting only that to this user, a second server instance is refused,
/// our open works and can still read the owner. (Windows lets tokio's
/// default client open through as well: CI showed it, so the client side
/// of the DACL is not what this test checks.)
#[cfg(windows)]
#[allow(unsafe_code)]
#[tokio::test]
async fn a_pipe_granting_only_the_client_mask_opens() {
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    // This user's SID, from a pipe of our own.
    let probe = format!(r"\\.\pipe\yip-mask-probe-{}", std::process::id());
    let _p = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&probe)
        .unwrap();
    let me = super::trust::pipe_server(&ClientOptions::new().open(&probe).unwrap())
        .user_sid
        .unwrap();

    // A pipe whose DACL grants `mask` to this user and nothing to anyone.
    let pipe_granting = |mask: u32, tag: &str| -> (String, NamedPipeServer) {
        let sddl: Vec<u16> = format!("D:P(A;;{mask:#x};;;{me})")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated SDDL string; `sd` receives a LocalAlloc'd
        // descriptor, freed below.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name = format!(r"\\.\pipe\yip-mask-{tag}-{}", std::process::id());
        // SAFETY: `sa` and the descriptor it points to are valid for the call.
        let server = unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .create_with_security_attributes_raw(
                    &name,
                    (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
                )
        }
        .unwrap();
        // SAFETY: frees the descriptor allocated above, once.
        unsafe { LocalFree(sd) };
        (name, server)
    };

    let (name, _server) = pipe_granting(super::PIPE_CLIENT_ACCESS, "client");
    // Not `first_pipe_instance`: that alone would be refused the same way.
    let squat = ServerOptions::new().create(&name).unwrap_err();
    assert_eq!(squat.raw_os_error(), Some(5), "{squat}");
    let client = super::winpipe::open_pipe(Path::new(&name)).unwrap();
    let info = super::trust::pipe_server(&client);
    assert!(
        info.owner_sid.is_ok(),
        "READ_CONTROL kept: {:?}",
        info.owner_sid
    );
    assert_eq!(super::PIPE_CLIENT_ACCESS, 0x0012_019b);

    // Control: with FILE_CREATE_PIPE_INSTANCE (0x4) granted too, the same
    // second instance is created, so the refusal above is the mask's.
    let (name, _server) = pipe_granting(super::PIPE_CLIENT_ACCESS | 0x4, "instance");
    let _second = ServerOptions::new().create(&name).unwrap();
}
