#!/usr/bin/env bash
# The desktop app against a stock yipd, end to end (#52).
#
# Two yipd (built from yip main) run in their own network namespaces,
# joined by a veth pair. The script checks that traffic crosses the
# tunnel, then runs src-tauri/tests/yipd_e2e.rs as the invoking user:
#   1. the app attaches to yipd A over its control socket (read role via
#      the user's group), sees the node, the peer and its traffic, streams
#      telemetry, rides out a yipd restart, and detaches;
#   2. with the socket closed to the user, the app reports the `yip`
#      group fix;
#   3. yip-core's LinuxTun device carries a packet (in `unshare -rn`).
# These are the app's control link and devices; the tunnel and its
# handshake are yipd's, which the ping across it checks.
#
# Usage (from the repo root, as a normal user with sudo):
#   YIPD_BIN=/path/to/yipd scripts/netns-yipd-e2e.sh
# Build yipd from the same yip rev yip-core pins, e.g.
#   cargo install --locked --git https://github.com/femboyisp/yip.git \
#     --rev <rev from crates/yip-core/Cargo.toml> yipd --root ~/.cache/yipd-e2e
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    : "${YIPD_BIN:?set YIPD_BIN to a yipd binary}"
    echo "[*] building the e2e tests as $(id -un)"
    exe() { # cargo test args... -> the test executable of target $TARGET
        cargo test "$@" --no-run --message-format=json 2>/dev/null | TARGET="$TARGET" python3 -c 'import json,os,sys
for l in sys.stdin:
    m=json.loads(l)
    if m.get("reason")=="compiler-artifact" and m.get("target",{}).get("name")==os.environ["TARGET"] and m.get("executable"):
        print(m["executable"])'
    }
    TEST_BIN="$(TARGET=yipd_e2e exe -p yip-app --test yipd_e2e)"
    CORE_BIN="$(TARGET=yip_core exe -p yip-core --lib)"
    [ -x "$TEST_BIN" ] && [ -x "$CORE_BIN" ] || { echo "could not build the tests"; exit 1; }
    exec sudo YIPD_BIN="$(readlink -f "$YIPD_BIN")" TEST_BIN="$TEST_BIN" CORE_BIN="$CORE_BIN" bash "$0" "$@"
fi

: "${SUDO_USER:?run as a normal user; the script elevates itself}"
: "${YIPD_BIN:?}" "${TEST_BIN:?}" "${CORE_BIN:?}"

NS_A="yipc-e2e-a-$$"
NS_B="yipc-e2e-b-$$"
IP_A=10.52.0.1
IP_B=10.52.0.2
RUN_DIR="/run/yipc-e2e-$$"   # root-owned, like yipd's /run/yipd
WORK="$(mktemp -d)"
PIDS=()

cleanup() {
    for p in "${PIDS[@]+"${PIDS[@]}"}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.3
    for p in "${PIDS[@]+"${PIDS[@]}"}"; do kill -9 "$p" 2>/dev/null || true; done
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    rm -rf "$RUN_DIR" "$WORK" "${FLAG_DIR:-}"
}
trap cleanup EXIT INT TERM

ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add "veth-a-$$" type veth peer name "veth-b-$$"
ip link set "veth-a-$$" netns "$NS_A"
ip link set "veth-b-$$" netns "$NS_B"
ip -n "$NS_A" link set lo up
ip -n "$NS_B" link set lo up
ip -n "$NS_A" addr add "$IP_A/24" dev "veth-a-$$"
ip -n "$NS_B" addr add "$IP_B/24" dev "veth-b-$$"
ip -n "$NS_A" link set "veth-a-$$" up
ip -n "$NS_B" link set "veth-b-$$" up

install -d -m 0755 -o root -g root "$RUN_DIR"
key() { grep "^$1=" <<<"$2" | cut -d= -f2; }
GEN_A="$("$YIPD_BIN" --genkey)"
GEN_B="$("$YIPD_BIN" --genkey)"
PUB_A="$(key public "$GEN_A")"
PUB_B="$(key public "$GEN_B")"
ADDR_A="$("$YIPD_BIN" --addr "$PUB_A")"
ADDR_B="$("$YIPD_BIN" --addr "$PUB_B")"

conf() { # name self-gen peer-gen listen peer-endpoint
    cat >"$WORK/$1.conf" <<EOF
local_private=$(key private "$2")
local_public=$(key public "$2")
listen=$4:51821
device=yip0
device_kind=tun
control_socket=$RUN_DIR/$1.sock
[peer]
public_key=$(key public "$3")
pq_public_key=$(key pq_public "$3")
endpoint=$5:51821
EOF
}
conf a "$GEN_A" "$GEN_B" "$IP_A" "$IP_B"
conf b "$GEN_B" "$GEN_A" "$IP_B" "$IP_A"

USER_GROUP="$(id -gn "$SUDO_USER")"
start() { # name netns
    # The invoking user's group gets the read role, as members of `yip` do.
    YIP_CONTROL_SOCKET_GROUP="$USER_GROUP" setsid ip netns exec "$2" \
        "$YIPD_BIN" "$WORK/$1.conf" </dev/null >>"$WORK/$1.log" 2>&1 &
    PIDS+=("$!")
    for _ in $(seq 1 100); do
        [ -S "$RUN_DIR/$1.sock" ] && ip -n "$2" link show yip0 >/dev/null 2>&1 && return 0
        sleep 0.1
    done
    echo "yipd $1 did not start"; cat "$WORK/$1.log"; exit 1
}
overlay() { # netns addr
    ip -n "$1" -6 addr add "$2/128" dev yip0 2>/dev/null || true
    ip -n "$1" -6 route add fd00::/8 dev yip0 2>/dev/null || true
    ip -n "$1" link set yip0 up
}
start a "$NS_A"
start b "$NS_B"
overlay "$NS_A" "$ADDR_A"
overlay "$NS_B" "$ADDR_B"

echo "[*] traffic: $ADDR_A -> $ADDR_B over yip"
for _ in $(seq 1 30); do
    ip netns exec "$NS_A" ping -6 -c 1 -W 1 "$ADDR_B" >/dev/null 2>&1 && break
    sleep 1
done
ip netns exec "$NS_A" ping -6 -c 5 -i 0.2 -W 2 "$ADDR_B"

echo "[*] the desktop app against yipd A"
# The test signals "connected" through a file it can write.
FLAG_DIR="$(sudo -u "$SUDO_USER" mktemp -d)"
FLAG="$FLAG_DIR/connected"
sudo -u "$SUDO_USER" env YIP_E2E_SOCKET="$RUN_DIR/a.sock" YIP_E2E_PEER_ADDR="$ADDR_B" \
    YIP_E2E_RESTART_FLAG="$FLAG" "$TEST_BIN" --ignored --exact desktop_attaches_to_a_stock_yipd_and_sees_traffic \
    --nocapture </dev/null &
TEST_PID=$!
for _ in $(seq 1 300); do
    [ -f "$FLAG" ] && break
    kill -0 "$TEST_PID" 2>/dev/null || break
    sleep 0.1
done
if [ -f "$FLAG" ]; then
    echo "[*] restarting yipd A under the app"
    kill "${PIDS[0]}"; wait "${PIDS[0]}" 2>/dev/null || true
    sleep 2
    start a "$NS_A"
    overlay "$NS_A" "$ADDR_A"
fi
wait "$TEST_PID"

echo "[*] a user outside the socket's group"
chmod 0600 "$RUN_DIR/a.sock"
sudo -u "$SUDO_USER" env YIP_E2E_DENIED_SOCKET="$RUN_DIR/a.sock" "$TEST_BIN" \
    --ignored --exact a_user_outside_the_group_is_told_to_join_it --nocapture </dev/null

echo "[*] yip-core's Linux TUN device, as the user in a user+net namespace"
sudo -u "$SUDO_USER" unshare -rn "$CORE_BIN" --ignored --exact \
    device::tests::test_linux_tun_carries_packets --nocapture </dev/null

echo "[ok] desktop <-> stock yipd e2e passed"
