#!/bin/sh
# Enable the boot-time kill-switch restore. It does nothing until the kill
# switch has been armed once (ConditionPathExists on its state file).
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable yip-netguard-restore.service || true
fi
exit 0
