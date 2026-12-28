#!/usr/bin/env bash
# Linux end-to-end test for yipd upgrades and the doctor bundle (#60).
#
# Two yipd nodes in their own network namespaces, joined by a veth pair
# (the layout of scripts/netns-yipd-e2e.sh):
#   node A: the node under test, supervised by systemd (from the yip .deb's
#           unit, put into A's netns with a runtime drop-in) or by runit (a
#           private runsv, for hosts without systemd);
#   node B: a plain yipd.
# Steps: connect, roam (change A's underlay address), arm a test kill switch
# (its own nft table, never #109's `inet yip_killswitch`), upgrade A with
# `yipc upgrade` (good binary, broken binary that must roll back, package),
# and take a `yipc doctor` bundle. Asserts the < 5 s upgrade budget, that B
# never sees a packet from A outside the tunnel, that the kill switch (and,
# with A_NS=, the per-link DNS) survive, and that no secret reaches the
# bundle.
#
# Run as root. Inputs (environment):
#   YIPC        path to the yipc binary (required)
#   YIPD_DEB    yip .deb to install (systemd mode); or
#   YIPD_BIN    yipd binary to use (runit mode)
#   YIPD_NEW    yipd to upgrade to (default: a copy of the installed one)
#   YIPD_MIXED_NEW  optional, space-separated: yipd builds that do not handshake
#               with the installed one (0.3.0 against 0.2.1). For each, A
#               is upgraded to it while B stays: first without
#               --accept-peer-loss (refused before anything changes, exit 4,
#               or rolled back when the versions do not show the break), then
#               with it (upgraded; B reported as not back), then back to A's
#               own build, after which B must be reachable again
#   BACKEND     systemd (default) or runit
#   A_NS        netns for node A (default: a fresh one). A_NS= (empty) runs A
#               in the root netns so systemd-resolved sees its link; CI only.
#   WORK        scratch directory (default: mktemp)
#
# systemd mode and the root-netns mode change the host (they install the
# package, own /etc/yip/yipd.conf and start yipd.service). They refuse to
# run unless GITHUB_ACTIONS=true or YIP_E2E_ALLOW_HOST_CHANGES=1, and refuse
# if yip is already installed or configured. runit mode with A in a netns
# touches nothing outside its namespaces and WORK.
set -euo pipefail

BACKEND=${BACKEND:-systemd}
A_NS=${A_NS-yipc60-a-$$}
B_NS=yipc60-b-$$
VA=yc60a$$
VB=yc60b$$
A_DEV=${A_DEV:-yip0}
B_DEV=yip0
A_IP=10.231.0.1
A_IP_ROAM=10.231.0.11
B_IP=10.231.0.2
PORT=4433
KS_TABLE="inet yip_e2e_killswitch"
BUDGET_MS=5000
DROPIN_DIR=/run/systemd/system/yipd.service.d
DROPIN=$DROPIN_DIR/50-yip-e2e-netns.conf
: "${YIPC:?set YIPC to the yipc binary}"
YIPC=$(readlink -f "$YIPC")

fail() { printf 'E2E FAIL: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail "run as root"

HOST_CHANGES=0
if [ "$BACKEND" = systemd ] || [ -z "$A_NS" ]; then HOST_CHANGES=1; fi
if [ "$HOST_CHANGES" = 1 ]; then
    if [ "${GITHUB_ACTIONS:-}" != true ] && [ "${YIP_E2E_ALLOW_HOST_CHANGES:-}" != 1 ]; then
        fail "BACKEND=$BACKEND${A_NS:- with A in the root netns} installs yip and runs yipd.service on this host; \
run it on a disposable CI runner (GITHUB_ACTIONS=true) or set YIP_E2E_ALLOW_HOST_CHANGES=1. \
For a local run use BACKEND=runit (A stays in a netns)."
    fi
fi
if [ "$BACKEND" = systemd ]; then
    [ ! -e /etc/yip/yipd.conf ] || fail "/etc/yip/yipd.conf exists: this host has a yip config; refusing to overwrite it"
    if dpkg-query -W -f='${Status}' yip 2>/dev/null | grep -q 'install ok installed'; then
        fail "the yip package is already installed; refusing to replace and purge it"
    fi
    if systemctl is-active --quiet yipd 2>/dev/null; then fail "yipd.service is running on this host"; fi
fi

WORK=${WORK:-$(mktemp -d /tmp/yip-e2e.XXXXXX)}
mkdir -p "$WORK"
chmod 0700 "$WORK"
WORK=$(readlink -f "$WORK")
B_PID=""
RUNSV_PID=""
PROBE_PID=""
INSTALLED=0

log() { printf '\n=== %s\n' "$*"; }
ina() { if [ -n "$A_NS" ]; then ip netns exec "$A_NS" "$@"; else "$@"; fi; }
inb() { ip netns exec "$B_NS" "$@"; }

cleanup() {
    set +e
    log "cleanup"
    [ -n "$PROBE_PID" ] && kill "$PROBE_PID" 2>/dev/null
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null
    if [ "$BACKEND" = systemd ]; then
        systemctl stop yipd 2>/dev/null
        rm -f "$DROPIN"
        rmdir "$DROPIN_DIR" 2>/dev/null
        if [ "$INSTALLED" = 1 ]; then
            rm -f /etc/yip/yipd.conf
            dpkg --purge yip >/dev/null 2>&1
            rm -f /usr/bin/yipd.yip-prev /usr/bin/.yipd.yip-upgrade.lock
        fi
        systemctl daemon-reload 2>/dev/null
    elif [ -n "$RUNSV_PID" ]; then
        sv force-stop "$WORK/sv/yipd" >/dev/null 2>&1
        kill "$RUNSV_PID" 2>/dev/null
    fi
    ina nft delete table $KS_TABLE 2>/dev/null
    ip netns del "$B_NS" 2>/dev/null
    if [ -n "$A_NS" ]; then ip netns del "$A_NS" 2>/dev/null; else ip link del "$VA" 2>/dev/null; fi
    wait 2>/dev/null
    return 0
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
log "network: A ($A_IP in ${A_NS:-the root netns}) <-> B ($B_IP in $B_NS)"
ip netns add "$B_NS"
ip link add "$VA" type veth peer name "$VB"
ip link set "$VB" netns "$B_NS"
if [ -n "$A_NS" ]; then
    ip netns add "$A_NS"
    ip link set "$VA" netns "$A_NS"
    ina ip link set lo up
fi
# Make-before-break roaming needs the new address to survive the old one's removal.
ina sysctl -qw "net.ipv4.conf.$VA.promote_secondaries=1"
ina ip addr add "$A_IP/24" dev "$VA"
ina ip link set "$VA" up
inb ip addr add "$B_IP/24" dev "$VB"
inb ip link set "$VB" up
inb ip link set lo up

# ---------------------------------------------------------------------------
log "install yipd ($BACKEND)"
if [ "$BACKEND" = systemd ]; then
    : "${YIPD_DEB:?set YIPD_DEB to the yip .deb}"
    INSTALLED=1
    dpkg -i "$YIPD_DEB"
    TARGET=$(systemctl show -p ExecStart --value yipd | sed -n 's/.*path=\([^ ;]*\).*/\1/p')
    [ -x "$TARGET" ] || fail "packaged yipd unit has no executable ExecStart ($TARGET)"
    A_CONF=/etc/yip/yipd.conf
    A_SOCK=/run/yipd/yip.sock
    if [ -n "$A_NS" ]; then
        mkdir -p "$DROPIN_DIR"
        printf '[Service]\nNetworkNamespacePath=/run/netns/%s\n' "$A_NS" > "$DROPIN"
        systemctl daemon-reload
    fi
else
    : "${YIPD_BIN:?set YIPD_BIN to a yipd binary}"
    TARGET=$WORK/bin/yipd
    mkdir -p "$WORK/bin"
    cp "$YIPD_BIN" "$TARGET"
    chmod 0755 "$TARGET"
    A_CONF=$WORK/a.conf
    A_SOCK=$WORK/a.sock
fi
"$TARGET" --version
B_BIN=$WORK/yipd-b
cp "$TARGET" "$B_BIN"

KA=$("$TARGET" --genkey)
KB=$("$TARGET" --genkey)
key() { printf '%s\n' "$1" | sed -n "s/^$2=//p"; }
# yipd before 0.3.0 has no such key, and its config no such line.
pq_seed() { printf '%s\n' "$1" | sed -n '/^local_pq_seed=/p'; }
A_PRIV=$(key "$KA" private)
B_PRIV=$(key "$KB" private)
A_OVL=$("$TARGET" --addr "$(key "$KA" public)")
B_OVL=$("$TARGET" --addr "$(key "$KB" public)")

umask 077
cat > "$A_CONF" <<EOF
local_private=$A_PRIV
local_public=$(key "$KA" public)
$(pq_seed "$KA")
listen=0.0.0.0:$PORT
device=$A_DEV
control_socket=$A_SOCK
[peer]
public_key=$(key "$KB" public)
pq_public_key=$(key "$KB" pq_public)
endpoint=$B_IP:$PORT
alias=node-b
EOF
cat > "$WORK/b.conf" <<EOF
local_private=$B_PRIV
local_public=$(key "$KB" public)
$(pq_seed "$KB")
listen=$B_IP:$PORT
device=$B_DEV
control_socket=$WORK/b.sock
[peer]
public_key=$(key "$KA" public)
pq_public_key=$(key "$KA" pq_public)
endpoint=$A_IP:$PORT
alias=node-a
EOF
umask 022

# B counts every packet from A that is not the tunnel's UDP: the leak meter.
inb nft -f - <<EOF
table inet yip_e2e_leak {
    counter leaks { }
    chain input {
        type filter hook input priority -10; policy accept;
        ip saddr 10.231.0.0/24 udp dport $PORT accept
        ip saddr 10.231.0.0/24 counter name leaks
    }
}
EOF
leaks() { inb nft list counter inet yip_e2e_leak leaks | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }

# ---------------------------------------------------------------------------
log "start nodes"
setsid ip netns exec "$B_NS" "$B_BIN" "$WORK/b.conf" </dev/null > "$WORK/b.log" 2>&1 &
B_PID=$!
if [ "$BACKEND" = systemd ]; then
    systemctl start yipd
    SVC_ARGS=(--backend systemd)
else
    mkdir -p "$WORK/sv/yipd"
    if [ -n "$A_NS" ]; then
        printf '#!/bin/sh\nexec 2>&1\nexec ip netns exec %s %s %s\n' "$A_NS" "$TARGET" "$A_CONF" > "$WORK/sv/yipd/run"
    else
        printf '#!/bin/sh\nexec 2>&1\nexec %s %s\n' "$TARGET" "$A_CONF" > "$WORK/sv/yipd/run"
    fi
    chmod 0755 "$WORK/sv/yipd/run"
    setsid runsv "$WORK/sv/yipd" </dev/null > "$WORK/a.log" 2>&1 &
    RUNSV_PID=$!
    SVC_ARGS=(--backend runit --service-dir "$WORK/sv/yipd")
fi

wait_ping() { # runner target: until the overlay answers (max ~10 s)
    local runner=$1 target=$2 i
    for i in $(seq 1 50); do
        $runner ping -c1 -W1 "$target" >/dev/null 2>&1 && return 0
        sleep 0.2
    done
    return 1
}
wait_ping ina "$B_OVL" || fail "A cannot reach B over the tunnel"
wait_ping inb "$A_OVL" || fail "B cannot reach A over the tunnel"
echo "connected: A $A_OVL <-> B $B_OVL"

# ---------------------------------------------------------------------------
log "roam: A's underlay $A_IP -> $A_IP_ROAM"
ina ip addr add "$A_IP_ROAM/24" dev "$VA"
ina ip addr del "$A_IP/24" dev "$VA"
wait_ping ina "$B_OVL" || fail "A lost B after roaming"
wait_ping inb "$A_OVL" || fail "B lost A after roaming"
B_SEES=$(printf '{"cmd":"list_peers"}\n' | socat - "UNIX-CONNECT:$WORK/b.sock" | grep -o '"endpoint":"[^"]*"' || true)
echo "B now sees A at $B_SEES"
case "$B_SEES" in *"$A_IP_ROAM:$PORT"*) ;; *) fail "B did not learn A's new endpoint ($B_SEES)";; esac

# ---------------------------------------------------------------------------
log "arm the test kill switch on A ($KS_TABLE: only the tunnel's UDP reaches the underlay)"
ina nft -f - <<EOF
table $KS_TABLE {
    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr 10.231.0.0/24 udp dport $PORT accept
        ip daddr 10.231.0.0/24 counter drop
    }
}
EOF
# Count leaks from here on (startup ICMP before arming is not a leak).
inb nft reset counter inet yip_e2e_leak leaks >/dev/null
if ina ping -c1 -W1 "$B_IP" >/dev/null 2>&1; then fail "kill switch armed but plaintext ping to $B_IP got through"; fi
wait_ping ina "$B_OVL" || fail "tunnel down with kill switch armed"
[ "$(leaks)" = 0 ] || fail "B saw $(leaks) non-tunnel packets from A"

DNS_CHECK=0
if [ -z "$A_NS" ] && command -v resolvectl >/dev/null && resolvectl status >/dev/null 2>&1; then
    log "per-link DNS on $A_DEV"
    resolvectl dns "$A_DEV" 10.231.0.53
    resolvectl domain "$A_DEV" '~e2e.yip'
    resolvectl dns "$A_DEV"
    DNS_CHECK=1
fi

# A probe that tries to leak plaintext the whole time the upgrades run.
( while :; do ina ping -c1 -W1 "$B_IP" >/dev/null 2>&1 || true; sleep 0.05; done ) </dev/null &
PROBE_PID=$!

check_state() { # after every upgrade
    ina nft list table $KS_TABLE >/dev/null || fail "kill switch table gone"
    if [ "$DNS_CHECK" = 1 ]; then
        resolvectl dns "$A_DEV" | grep -q 10.231.0.53 || fail "per-link DNS lost: $(resolvectl dns "$A_DEV")"
        resolvectl domain "$A_DEV" | grep -q 'e2e.yip' || fail "per-link domain lost: $(resolvectl domain "$A_DEV")"
    fi
    wait_ping ina "$B_OVL" || fail "tunnel down after upgrade"
    [ "$(leaks)" = 0 ] || fail "B saw $(leaks) non-tunnel packets from A"
}

run_upgrade() { # name expected-exit args...
    local name=$1 want=$2; shift 2
    local rc=0
    ina "$YIPC" upgrade "${SVC_ARGS[@]}" --target "$TARGET" --config "$A_CONF" --socket "$A_SOCK" \
        --dns-link "$A_DEV" --killswitch-table "$KS_TABLE" --json "$@" </dev/null > "$WORK/$name.json" || rc=$?
    cat "$WORK/$name.json"
    [ "$rc" = "$want" ] || fail "$name: yipc exited $rc, expected $want"
}
ms() { sed -n 's/.*"total_ms": \([0-9]*\).*/\1/p' "$WORK/$1.json" | head -1; }

# ---------------------------------------------------------------------------
log "upgrade 1: new binary"
NEW=$WORK/yipd-new
cp "${YIPD_NEW:-$TARGET}" "$NEW"
chmod 0755 "$NEW"
run_upgrade upgrade-binary 0 --binary "$NEW"
T1=$(ms upgrade-binary)
[ "$T1" -lt "$BUDGET_MS" ] || fail "binary upgrade took ${T1} ms (budget ${BUDGET_MS} ms)"
cmp -s "$NEW" "$TARGET" || fail "target is not the new binary"
check_state

log "upgrade 2: broken binary must roll back"
GOOD_SUM=$(sha256sum < "$TARGET")
BAD=$WORK/yipd-broken
# It claims the running version (plus a suffix), so no wire-protocol break is
# seen and the health check is what refuses it.
BAD_V="$("$TARGET" --version)-broken"
printf '#!/bin/sh\nif [ "$1" = --version ]; then echo "%s"; exit 0; fi\necho "broken yipd" >&2\nexit 1\n' "$BAD_V" > "$BAD"
chmod 0755 "$BAD"
run_upgrade upgrade-rollback 2 --binary "$BAD" --health-timeout-ms 3000
grep -q '"result": "rolled_back"' "$WORK/upgrade-rollback.json" || fail "no rollback recorded"
[ "$(sha256sum < "$TARGET")" = "$GOOD_SUM" ] || fail "rollback did not restore the previous binary"
T2=$(ms upgrade-rollback)
check_state

T3=n/a
if [ "$BACKEND" = systemd ]; then
    log "upgrade 3: package (reinstall, with the same package as rollback)"
    PKG=$(readlink -f "$YIPD_DEB")
    # The rollback just restarted A. B takes one new handshake of a peer in
    # 5 s, and an upgrade does not normally follow another within that.
    sleep 6
    run_upgrade upgrade-package 0 --package "$PKG" --rollback-package "$PKG"
    T3=$(ms upgrade-package)
    [ "$T3" -lt "$BUDGET_MS" ] || fail "package upgrade took ${T3} ms (budget ${BUDGET_MS} ms)"
    check_state
fi
kill "$PROBE_PID" 2>/dev/null || true
PROBE_PID=""

# ---------------------------------------------------------------------------
log "doctor --bundle"
BUNDLE=$WORK/doctor.tar.gz
ina "$YIPC" doctor "${SVC_ARGS[@]}" --target "$TARGET" --config "$A_CONF" --socket "$A_SOCK" \
    --bundle "$BUNDLE" </dev/null
mkdir -p "$WORK/bundle"
tar -xzf "$BUNDLE" -C "$WORK/bundle"
find "$WORK/bundle" -type f | sort
[ "$(stat -c %a "$BUNDLE")" = 600 ] || fail "bundle is not mode 0600"
for f in yipd.conf.redacted control/status.json control/list_peers.json net/nft.txt logs/yipd.log; do
    [ -s "$WORK/bundle/yip-doctor/$f" ] || fail "bundle lacks $f"
done
for secret in "$A_PRIV" "${A_PRIV^^}" "$B_PRIV" "${B_PRIV^^}" "$A_IP_ROAM" "$B_IP"; do
    if grep -rqF -- "$secret" "$WORK/bundle"; then fail "bundle leaks ${secret:0:8}..."; fi
done
grep -q "local_private=<redacted>" "$WORK/bundle/yip-doctor/yipd.conf.redacted" || fail "config not redacted"
grep -q '"established"' "$WORK/bundle/yip-doctor/control/list_peers.json" || fail "peer state missing from bundle"
echo "bundle: no secrets, no underlay addresses"

# ---------------------------------------------------------------------------
MIXED_RESULT=n/a
below_03() { # VERSION-LINE: true below 0.3
    local v
    v=$(printf '%s' "$1" | sed -n 's/[^0-9]*\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p')
    set -- $v
    [ $# -ge 2 ] && [ "$1" -eq 0 ] && [ "$2" -lt 3 ]
}
mixed_upgrade() { # name binary args...
    local name=$1 bin=$2; shift 2
    local rc=0
    ina "$YIPC" upgrade "${SVC_ARGS[@]}" --target "$TARGET" --config "$A_CONF" --socket "$A_SOCK" \
        --dns-link "$A_DEV" --killswitch-table "$KS_TABLE" --json --binary "$bin" "$@" \
        </dev/null > "$WORK/$name.json" 2> "$WORK/$name.err" || rc=$?
    cat "$WORK/$name.json" "$WORK/$name.err"
    return "$rc"
}
# One pass per build in YIPD_MIXED_NEW (space-separated): A to that build,
# which does not handshake with B's, without and with --accept-peer-loss;
# then A back to its own build, and the tunnel must return.
mixed_pass() { # n binary
    local n=$1 src=$2 rc result
    local mixed=$WORK/yipd-mixed-$n orig=$WORK/yipd-orig-$n
    cp "$src" "$mixed"; chmod 0755 "$mixed"
    cp "$TARGET" "$orig"; chmod 0755 "$orig"
    local from_v to_v break_shown
    from_v=$("$TARGET" --version)
    to_v=$("$mixed" --version)
    log "mixed $n: A $from_v -> $to_v (a build that does not handshake with B's), B stays on $("$B_BIN" --version)"
    wait_ping ina "$B_OVL" || fail "mixed $n: tunnel down before the step"
    if below_03 "$from_v" && ! below_03 "$to_v"; then break_shown=1; else break_shown=0; fi
    local good_sum
    good_sum=$(sha256sum < "$TARGET")

    log "mixed $n.1: without --accept-peer-loss"
    rc=0; mixed_upgrade "mixed$n-plain" "$mixed" || rc=$?
    if [ "$break_shown" = 1 ]; then
        [ "$rc" = 4 ] || fail "mixed $n.1: yipc exited $rc, expected 4 (refused)"
        grep -q '"result": "refused"' "$WORK/mixed$n-plain.json" || fail "mixed $n.1: no refusal recorded"
        grep -q "whole mesh" "$WORK/mixed$n-plain.err" || fail "mixed $n.1: no whole-mesh notice"
        grep -q "Nothing was changed" "$WORK/mixed$n-plain.err" || fail "mixed $n.1: refusal does not say nothing changed"
        result="refused before any change"
    else
        # The versions do not show the break (a build from between the
        # two releases still calls itself 0.2.1): the health check finds B missing and rolls back.
        [ "$rc" = 2 ] || fail "mixed $n.1: yipc exited $rc, expected 2 (rolled back)"
        grep -q '"result": "rolled_back"' "$WORK/mixed$n-plain.json" || fail "mixed $n.1: no rollback recorded"
        grep -q "peers not re-established" "$WORK/mixed$n-plain.json" || fail "mixed $n.1: rollback not for the missing peer"
        result="rolled back (B not back; versions do not show the break)"
    fi
    [ "$(sha256sum < "$TARGET")" = "$good_sum" ] || fail "mixed $n.1: the binary was changed"
    check_state
    wait_ping ina "$B_OVL" || fail "mixed $n.1: A does not reach B afterwards"

    log "mixed $n.2: with --accept-peer-loss"
    rc=0; mixed_upgrade "mixed$n-accepted" "$mixed" --accept-peer-loss || rc=$?
    [ "$rc" = 0 ] || fail "mixed $n.2: yipc exited $rc, expected 0"
    grep -q '"result": "upgraded"' "$WORK/mixed$n-accepted.json" || fail "mixed $n.2: not upgraded"
    cmp -s "$mixed" "$TARGET" || fail "mixed $n.2: target is not the new binary"
    if [ "$break_shown" = 1 ]; then
        grep -q "whole mesh" "$WORK/mixed$n-accepted.err" || fail "mixed $n.2: no whole-mesh warning before the upgrade"
    fi
    ina nft list table $KS_TABLE >/dev/null || fail "mixed $n.2: kill switch table gone"
    [ "$(leaks)" = 0 ] || fail "mixed $n.2: B saw $(leaks) non-tunnel packets from A"
    if wait_ping ina "$B_OVL"; then
        echo "mixed $n.2: A still reaches B over the tunnel"
        result="$result; accepted: upgraded, B still reachable"
    else
        echo "mixed $n.2: A no longer reaches B (the versions do not handshake), as expected"
        result="$result; accepted: upgraded, B unreachable as expected"
    fi

    log "mixed $n.3: A back to $from_v"
    rc=0; mixed_upgrade "mixed$n-back" "$orig" --accept-peer-loss || rc=$?
    [ "$rc" = 0 ] || fail "mixed $n.3: yipc exited $rc, expected 0"
    cmp -s "$orig" "$TARGET" || fail "mixed $n.3: target is not A's own build"
    wait_ping ina "$B_OVL" || fail "mixed $n.3: A does not reach B after going back"
    check_state
    result="$result; back: B reachable"
    if [ "$MIXED_RESULT" = n/a ]; then MIXED_RESULT="[$n] $result"; else MIXED_RESULT="$MIXED_RESULT / [$n] $result"; fi
}
if [ -n "${YIPD_MIXED_NEW:-}" ]; then
    n=0
    for bin in $YIPD_MIXED_NEW; do
        n=$((n + 1))
        mixed_pass "$n" "$bin"
    done
fi

log "results"
printf 'binary upgrade:   %s ms\nrollback:         %s ms\npackage upgrade:  %s ms\nleaks seen by B:  %s\nmixed mesh:       %s\n' \
    "$T1" "$T2" "$T3" "$(leaks)" "$MIXED_RESULT"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "### Linux E2E ($BACKEND, A in ${A_NS:+a netns}${A_NS:-the root netns})"
        echo "| step | result |"
        echo "|---|---|"
        echo "| connect + roam | ok |"
        echo "| binary upgrade | ${T1} ms |"
        echo "| broken binary rolled back | ${T2} ms |"
        echo "| package upgrade | ${T3} ms |"
        echo "| kill switch held; DNS kept (checked: $DNS_CHECK); leaks seen by B | $(leaks) |"
        echo "| doctor bundle | no secrets |"
        echo "| mixed mesh (A upgraded, B not) | $MIXED_RESULT |"
    } >> "$GITHUB_STEP_SUMMARY"
fi
echo "E2E PASS"
