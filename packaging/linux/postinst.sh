#!/bin/sh
# Start the kill-switch watcher (it idles until the kill switch is armed)
# and enable it at boot; on upgrade, restart it on the new binary.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable yip-netguard.service || true
    systemctl restart yip-netguard.service || true
fi
exit 0
