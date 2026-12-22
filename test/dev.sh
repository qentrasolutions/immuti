#!/bin/sh
# Starts both services on this machine without ZFS (root required).
# Usage: test/dev.sh DIR ; console https://localhost:8443, S3 https://localhost:9000
set -eu
D=$(realpath "$1"); BIN=$(realpath "$(dirname "$0")/../bin/immuti")
id immuti >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin immuti
mkdir -p "$D/pool" "$D/run"; chmod 755 "$D" "$D/pool" "$D/run"
install -d -o immuti -m 700 "$D/app"
"$BIN" guard -dev -state "$D/guard" -mount "$D/pool" -socket "$D/run/guard.sock" >"$D/guard.log" 2>&1 &
echo $! >"$D/guard.pid"
i=0; until [ -S "$D/run/guard.sock" ] || [ $i -gt 50 ]; do sleep 0.1; i=$((i+1)); done
setpriv --reuid=immuti --regid=immuti --clear-groups "$BIN" serve -state "$D/app" -mount "$D/pool" -socket "$D/run/guard.sock" \
	-web :8443 -s3 :9000 -reset-token "$D/run/reset" >"$D/app.log" 2>&1 &
echo $! >"$D/app.pid"
