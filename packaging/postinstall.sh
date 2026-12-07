#!/bin/sh
# See a new or changed unit; an upgrade takes effect at the next restart.
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
