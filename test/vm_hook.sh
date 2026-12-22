#!/bin/sh
# TEST_HOOK for image/build.sh: adds a root shell on the second serial port, so
# that tests can play an attacker who already controls the system.
# Images built with it must never be used in production.
set -eu
cat >"$1/etc/systemd/system/test-shell.service" <<'EOF'
[Unit]
Description=TEST BUILD root shell
DefaultDependencies=no
After=systemd-udevd.service
[Service]
ExecStart=/bin/sh
StandardInput=tty-force
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS1
Restart=always
[Install]
WantedBy=sysinit.target
EOF
chroot "$1" systemctl enable -q test-shell
# BREAK=1 builds a version that never reports itself healthy, to test rollback.
if [ "${BREAK:-}" = 1 ]; then
	printf '#!/bin/sh\necho "broken on purpose"\nexec /usr/bin/systemctl reboot\n' >"$1/usr/lib/immuti/health"
fi
