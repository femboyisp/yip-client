#!/bin/sh
# Builds yip-netguard in release mode and stages it where tauri.conf.json's
# bundle.linux.*.files entries expect it (packaging/linux/build/).
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
target=${CARGO_TARGET_DIR:-$root/target}
cargo build --release --locked -p yip-netguard --manifest-path "$root/Cargo.toml"
mkdir -p "$root/packaging/linux/build"
install -m 0755 "$target/release/yip-netguard" "$root/packaging/linux/build/yip-netguard"
echo "staged $root/packaging/linux/build/yip-netguard"
