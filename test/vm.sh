#!/bin/sh
# Boots an image in QEMU. Usage: test/vm.sh IMAGE DIR
# EXTRA adds QEMU options, for example EXTRA='-rtc base=2040-01-01'.
# Six 8 GB data disks plus two small NVMe disks. Forwards 18443 (console), 19000
# (S3) and 14445 (SMB). Sockets in DIR: qmp, tui (ttyS0), shell (ttyS1, TEST_HOOK).
set -eu
IMG=$1; D=$2; mkdir -p "$D"
[ -f "$D/boot.qcow2" ] || qemu-img create -q -f qcow2 -b "$(realpath "$IMG")" -F raw "$D/boot.qcow2"
[ -f "$D/vars.fd" ] || cp /usr/share/OVMF/OVMF_VARS_4M.fd "$D/vars.fd"
A=
for i in 1 2 3 4 5 6; do
	[ -f "$D/d$i.qcow2" ] || qemu-img create -q -f qcow2 "$D/d$i.qcow2" 8G
	A="$A -drive if=none,id=d$i,file=$D/d$i.qcow2,cache=unsafe,discard=unmap -device scsi-hd,id=disk$i,drive=d$i,serial=HDD$i"
done
for i in 1 2; do
	[ -f "$D/n$i.qcow2" ] || qemu-img create -q -f qcow2 "$D/n$i.qcow2" 2G
	A="$A -drive if=none,id=n$i,file=$D/n$i.qcow2,cache=unsafe -device nvme,drive=n$i,serial=NVME$i"
done
if [ -w /dev/kvm ]; then ACC="-accel kvm -cpu host"; else ACC="-accel tcg,thread=multi,tb-size=1024 -cpu max"; fi
# shellcheck disable=SC2086
exec qemu-system-x86_64 -machine q35 $ACC -smp 4 -m 6G -display none -vga std -monitor none \
	-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive if=pflash,format=raw,file="$D/vars.fd" \
	-drive if=none,id=boot,file="$D/boot.qcow2",cache=unsafe -device virtio-blk-pci,drive=boot,bootindex=0,serial=BOOT \
	-device virtio-scsi-pci,id=scsi $A \
	-netdev user,id=n0,hostfwd=tcp:127.0.0.1:18443-:443,hostfwd=tcp:127.0.0.1:19000-:9000,hostfwd=tcp:127.0.0.1:14445-:445,hostfwd=tcp:127.0.0.1:10022-:22 \
	-device virtio-net-pci,netdev=n0 -device virtio-rng-pci \
	-chardev socket,id=tui,path="$D/tui",server=on,wait=off,logfile="$D/tui.log" -serial chardev:tui \
	-chardev socket,id=sh,path="$D/shell",server=on,wait=off,logfile="$D/shell.log" -serial chardev:sh \
	-qmp unix:"$D/qmp",server=on,wait=off ${EXTRA:-}
