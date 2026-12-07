#!/bin/sh
# Forget the removed unit, and any failure it left listed.
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	systemctl reset-failed hkr-connector.service >/dev/null 2>&1 || true
fi
# The enrollment, its private key and the cached images go with the
# package: on deb's purge, and on rpm's erase, which has no purge. deb's
# plain remove keeps them for a reinstall. rpm passes 1 on an upgrade.
case "$1" in
purge | 0)
	rm -rf /var/lib/hkr-connector
	;;
esac
exit 0
