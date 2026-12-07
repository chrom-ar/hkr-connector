#!/bin/sh
# Stop the connector when the package is removed, not upgraded: left
# running, the root daemon would stay connected to HKr from a deleted
# binary. Stopping it removes its toolbox. deb passes "remove", rpm 0.
case "$1" in
remove | purge | 0)
	if [ -d /run/systemd/system ]; then
		systemctl disable --now hkr-connector.service >/dev/null 2>&1 || true
	fi
	;;
esac
exit 0
