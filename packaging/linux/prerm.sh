#!/bin/sh
# On removal (deb: remove/purge; rpm: $1 = 0), not on upgrade: stop the
# watcher, then take the kill switch down and revert DNS while the helper is
# still installed. Otherwise uninstalling would leave the nftables table and
# ip rules blocking all traffic with no tool left to remove them.
case "$1" in
    remove|purge|0)
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl disable --now yip-netguard.service || true
        fi
        if [ -x /usr/bin/yip-netguard ]; then
            /usr/bin/yip-netguard killswitch disarm || true
            /usr/bin/yip-netguard dns revert || true
        fi
        ;;
esac
exit 0
