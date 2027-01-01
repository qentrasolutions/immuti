#!/bin/sh
# Fresh dev instance plus the S3 tests. Root required; leaves DIR behind.
set -eu
cd "$(dirname "$0")"
D=${1:-/srv/imt}
kill $(cat "$D"/*.pid 2>/dev/null) 2>/dev/null || true; sleep 1
[ -d "$D" ] && { chattr -R -i -a "$D" 2>/dev/null || true; rm -rf "$D"; }
mkdir -p "$D"; ./dev.sh "$D"; sleep 2
NO_PROXY='*' no_proxy='*' python3 s3_test.py 127.0.0.1 8443 9000 "$(cat "$D/app/setup-token")" "$D/cred.json"
NO_PROXY='*' no_proxy='*' python3 connect_test.py 127.0.0.1 8443 9000 "$D/cred.json"
