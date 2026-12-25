//! Runs the real helper binary as the yip-group copy (`yip-netguard-user`)
//! under a simulated non-root pkexec caller and checks that the restricted
//! policy refuses admin-only requests before touching the system. No root
//! is needed: every refused command fails before any `nft`, `ip` or D-Bus
//! call.

#![cfg(target_os = "linux")]

use std::process::Command;

fn helper_named(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::copy(env!("CARGO_BIN_EXE_yip-netguard"), &path).unwrap();
    (dir, path)
}

/// Runs `cmd`, retrying while a freshly copied binary is still "busy": a
/// parallel test's fork can briefly hold the copy's write descriptor.
fn output(cmd: &mut Command) -> std::process::Output {
    for _ in 0..100 {
        match cmd.output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => return other.unwrap(),
        }
    }
    panic!("executable stayed busy");
}

fn user_helper() -> (tempfile::TempDir, std::path::PathBuf) {
    helper_named("yip-netguard-user")
}

fn run(helper: &std::path::Path, pkexec_uid: &str, args: &str) -> (bool, String) {
    let out = output(
        Command::new(helper)
            .args(args.split_whitespace())
            .env("PKEXEC_UID", pkexec_uid)
            .env_remove("YIP_NETGUARD_STATE_DIR"),
    );
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn restricted_copy_refuses_admin_only_requests() {
    let (_dir, helper) = user_helper();
    for args in [
        "killswitch arm --tunnel eth0",
        "killswitch arm --tunnel yip0 --fwmark 0x1",
        "killswitch restore",
        "dns apply --link yip0 --server 1.1.1.1:53 --domain home.yip",
        "dns apply --link yip0 --server [fd00::1]:53 --domain home.yip --route-all",
        "dns apply --link lo --server [fd00::1]:53 --domain home.yip",
    ] {
        let (ok, stderr) = run(&helper, "1000", args);
        assert!(!ok, "{args} must be refused");
        assert!(
            stderr.contains("administrator authentication"),
            "{args}: {stderr}"
        );
    }
}

#[test]
fn restricted_copy_still_rejects_malformed_input() {
    let (_dir, helper) = user_helper();
    for args in [
        "killswitch arm --tunnel yip0;id",
        "killswitch arm --tunnel yip0 --bogus",
        "dns apply --link yip0 --server nope --domain a.yip",
    ] {
        let (ok, stderr) = run(&helper, "1000", args);
        assert!(!ok, "{args}");
        assert!(stderr.contains("invalid"), "{args}: {stderr}");
    }
}

#[test]
fn harmless_commands_pass_the_policy() {
    let (_dir, helper) = user_helper();
    let (ok, stderr) = run(&helper, "1000", "killswitch print --tunnel yip0");
    assert!(ok, "{stderr}");
}

#[test]
fn any_other_copy_name_is_restricted_too() {
    // Fail closed: only the admin copy's name skips the policy.
    let (_dir, helper) = helper_named("yip-netguard-renamed");
    let (ok, stderr) = run(
        &helper,
        "1000",
        "dns apply --link lo --server 1.1.1.1:53 --domain a.example --route-all --backend resolv-conf",
    );
    assert!(!ok);
    assert!(stderr.contains("administrator authentication"), "{stderr}");
}

#[test]
fn root_and_admin_callers_are_not_restricted() {
    // The same admin-only request succeeds for root (no PKEXEC_UID) and for
    // an authenticated admin (the admin copy under pkexec). It goes to temp
    // files through the test-only path overrides, so nothing real changes.
    for pkexec_uid in [None, Some("1000")] {
        let (_dir, helper) = helper_named("yip-netguard");
        let tmp = tempfile::tempdir().unwrap();
        let resolv = tmp.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 192.0.2.1\n").unwrap();
        let mut cmd = Command::new(&helper);
        cmd.args(
            "dns apply --link lo --server 1.1.1.1:53 --domain a.example --route-all --backend resolv-conf"
                .split_whitespace(),
        )
        .env("YIP_NETGUARD_STATE_DIR", tmp.path().join("state"))
        .env("YIP_NETGUARD_RESOLV_CONF", &resolv);
        match pkexec_uid {
            Some(uid) => {
                // An authenticated admin under pkexec: the path overrides are
                // ignored there, so use a request that passes the policy but
                // is a no-op (yipd reports it manages OS DNS itself). The
                // restricted copy refuses --yipd-status outright.
                let managed =
                    r#"{"ok":true,"enabled":true,"os_backend":"resolved","mesh_domain":"a.yip"}"#;
                let out = output(
                    Command::new(&helper)
                        .args([
                            "dns",
                            "apply",
                            "--link",
                            "lo",
                            "--yipd-status",
                            managed,
                            "--route-all",
                        ])
                        .env("PKEXEC_UID", uid),
                );
                let stdout = String::from_utf8_lossy(&out.stdout);
                assert!(
                    out.status.success(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(stdout.contains("nothing to do"), "{stdout}");
                let (_d, user) = user_helper();
                let out = output(
                    Command::new(&user)
                        .args(["dns", "apply", "--link", "lo", "--yipd-status", managed])
                        .env("PKEXEC_UID", uid),
                );
                assert!(!out.status.success());
                drop(cmd);
            }
            None => {
                cmd.env_remove("PKEXEC_UID");
                let out = output(&mut cmd);
                assert!(
                    out.status.success(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let written = std::fs::read_to_string(&resolv).unwrap();
                assert!(written.contains("nameserver 1.1.1.1"), "{written}");
                assert!(written.contains("#yip-netguard-off# nameserver 192.0.2.1"));
            }
        }
    }
}

#[test]
fn dns_restore_reapplies_saved_state() {
    // Root path (no PKEXEC_UID) on temp files through the test overrides.
    let (_dir, helper) = helper_named("yip-netguard");
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let resolv = tmp.path().join("resolv.conf");
    let original = "nameserver 192.0.2.1\nsearch example.org\n";
    std::fs::write(&resolv, original).unwrap();
    let helper_run = |args: &str| {
        output(
            Command::new(&helper)
                .args(args.split_whitespace())
                .env_remove("PKEXEC_UID")
                .env("YIP_NETGUARD_STATE_DIR", &state)
                .env("YIP_NETGUARD_RESOLV_CONF", &resolv),
        )
    };

    // Nothing saved: success, nothing done.
    let out = helper_run("dns restore");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert_eq!(std::fs::read_to_string(&resolv).unwrap(), original);

    let out = helper_run(
        "dns apply --link lo --server 10.233.0.1:53 --domain home.yip --backend resolv-conf",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let applied = std::fs::read_to_string(&resolv).unwrap();
    assert!(applied.contains("nameserver 10.233.0.1"), "{applied}");

    // The managed block is lost; restore brings back exactly what was applied,
    // and a second restore changes nothing.
    std::fs::write(&resolv, original).unwrap();
    for _ in 0..2 {
        let out = helper_run("dns restore");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(std::fs::read_to_string(&resolv).unwrap(), applied);
    }
    let out = helper_run("dns revert");
    assert!(out.status.success());
    assert_eq!(std::fs::read_to_string(&resolv).unwrap(), original);

    // State saved before `dns restore` existed has no config: fail, so an
    // upgrade coordinator rolls back instead of assuming DNS is back.
    std::fs::write(
        state.join("dns.json"),
        r#"{"backend":"resolv-conf","link":"lo"}"#,
    )
    .unwrap();
    let out = helper_run("dns restore");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("dns apply"));
}
