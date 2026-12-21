#!/bin/sh
# On removal (not upgrade), drop the boot hook. An armed kill switch stays
# armed until `yip-netguard killswitch disarm`, so uninstalling never opens
# a leak by itself.
case "$1" in
    remove|purge|0)
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl disable yip-netguard-restore.service || true
        fi
        ;;
esac
exit 0
