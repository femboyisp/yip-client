//! Runs the real helper binary as the yip-group copy (`yip-netguard-user`)
//! under a simulated non-root pkexec caller and checks that the restricted
//! policy refuses admin-only requests before touching the system. No root
//! is needed: every refused command fails before any `nft`, `ip` or D-Bus
//! call.

#![cfg(target_os = "linux")]

use std::process::Command;

fn user_helper() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("yip-netguard-user");
    std::fs::copy(env!("CARGO_BIN_EXE_yip-netguard"), &path).unwrap();
    (dir, path)
}

fn run(helper: &std::path::Path, pkexec_uid: &str, args: &str) -> (bool, String) {
    let out = Command::new(helper)
        .args(args.split_whitespace())
        .env("PKEXEC_UID", pkexec_uid)
        .env_remove("YIP_NETGUARD_STATE_DIR")
        .output()
        .unwrap();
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
