#!/usr/bin/env bash
# Exercise a local yip checkout without changing either project's lockfile.
set -euo pipefail
root=$(cd "$(dirname "$0")"/../.. && pwd)
yip=$(cd "${1:?usage: scripts/e2e/handshake-v3.sh /path/to/yip}" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{crates,probe/src,probe/tests}
cp "$root"/Cargo.lock "$work/"
cp -R "$root"/crates/{yip-core,yip-conf} "$work/crates/"
cp "$yip"/bin/yipd/src/{handshake,control_codec,wire_glue}.rs "$work/probe/src/"
cp "$root"/scripts/e2e/handshake-v3.rs "$work/probe/tests/cross.rs"
cat > "$work/probe/src/lib.rs" <<'RS'
// Import only the daemon handshake and its local dependencies.
#![allow(unfulfilled_lint_expectations)]
pub mod control_codec;
pub mod handshake;
pub mod wire_glue;
RS
cd "$work"
# Exclude desktop dependencies and keep all yip crates on the same source.
python3 - "$root" "$yip" <<'PY'
import json
from pathlib import Path
import re
import sys

root, yip = map(Path, sys.argv[1:])
original = (root / "Cargo.toml").read_text()
Path("Cargo.toml").write_text(re.sub(r"members = \[[^\]]*\]",
    'members = ["crates/yip-core", "crates/yip-conf", "probe"]', original, count=1))

def dep(name):
    path = json.dumps(str(yip / "crates" / name))
    return f"{name} = {{ path = {path} }}"

core = Path("crates/yip-core/Cargo.toml")
core.write_text(re.sub(r"^(yip-(?!conf\b)[\w-]+) = .*$", lambda m: dep(m[1]),
                       core.read_text(), flags=re.MULTILINE))

with Path("probe/Cargo.toml").open("w") as out:
    print("""[package]
name = "daemon-probe"
version = "0.0.0"
edition.workspace = true
publish = false
[dependencies]
blake3 = "1"
zeroize = "1"
yip-core = { path = "../crates/yip-core" }""", file=out)
    for name in ("crypto", "io", "membership", "transport", "wire"):
        print(dep("yip-" + name), file=out)
PY

export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-1}
cargo +1.100 metadata --format-version 1 >/dev/null
cargo +1.100 test --locked -p daemon-probe --test cross
cargo +1.100 test --locked -p yip-core --test yipd_interop_tests --no-run
cargo +1.100 clippy --locked -p yip-core --lib --test mobile_tests --test yipd_interop_tests -- -D warnings
# The engine tests need UDP loopback, including IPv6. Only configure the
# freshly created network namespace, never the host.
unshare --user --map-root-user --net --fork bash -ec '
    ip link set lo up
    cargo +1.100 test --offline --locked -p yip-core --lib mobile:: -- --test-threads=1
    cargo +1.100 test --offline --locked -p yip-core --test mobile_tests -- --test-threads=1
'

# Optional full-stack checks. Keep each daemon, TUN and nftables ruleset
# isolated in its own user, PID, mount and network namespaces.
if [[ -n ${YIP_BIN_DIR:-} ]]; then
    [[ $YIP_BIN_DIR == /* && -c /dev/net/tun ]]
    for program in yipd yip-ctrl yip-ca yip-rendezvous; do
        [[ -x "$YIP_BIN_DIR/$program" ]]
    done
    tests=$(cargo +1.100 test --locked -p yip-core --test yipd_interop_tests --no-run --message-format=json |
        jq -r 'select(.executable and .target.name == "yipd_interop_tests").executable')
    [[ -x "$tests" ]]
    cases=$("$tests" --list --ignored --format terse | sed -n 's/: test$//p')
    [[ -n $cases ]]
    while IFS= read -r name; do
        timeout 170s unshare --user --map-root-user --net --mount --propagation private \
            --pid --fork --mount-proc bash -ec '
                [[ $$ == 1 && $EUID == 0 && $(ip link show | grep -c "^[0-9]") == 1 ]]
                mount -t tmpfs tmpfs /run
                mkdir /run/home
                export HOME=/run/home TMPDIR=/run TOKIO_WORKER_THREADS=1
                exec "$1" --exact "$2" --ignored --test-threads=1
            ' bash "$tests" "$name"
    done <<< "$cases"
fi
