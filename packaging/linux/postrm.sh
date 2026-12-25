#!/bin/sh
# deb purge, or rpm erase ($1 = 0): drop the saved kill-switch and DNS state.
case "$1" in
    purge|0)
        rm -rf /var/lib/yip-netguard
        ;;
esac
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
exit 0
