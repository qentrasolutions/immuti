#!/bin/bash
# Builds the appliance: a bootable disk image and a signed update bundle.
#
#   VERSION=1.0.0 KEY=/safe/place/update.key image/build.sh OUTDIR
#
# Options (environment):
#   FIRMWARE=0        leave out linux-firmware (virtual machines only)
#   SB_KEY, SB_CERT   sign for UEFI Secure Boot with this key and certificate
#   MIRROR            Ubuntu mirror
#   NOTICE            text shown on both consoles, marks builds not meant for production
#   TEST_HOOK         script run on the root filesystem; for automated tests only
#
# Needs root on Ubuntu 24.04 with: debootstrap squashfs-tools cryptsetup-bin
# systemd-ukify systemd-boot-efi mtools dosfstools gdisk golang
set -euo pipefail
: "${VERSION:?}" "${KEY:?update signing key, see: immuti keygen}"
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(dirname "$HERE")
OUT=$(realpath -m "${1:?output directory}")
MIRROR=${MIRROR:-http://archive.ubuntu.com/ubuntu}
R=$OUT/root
mkdir -p "$OUT"
umask 022

mounts() { for m in proc sys dev; do mount --rbind /$m "${R:?}/$m"; mount --make-rslave "${R:?}/$m"; done; }
unmounts() { for m in proc sys dev; do if mountpoint -q "${R:?}/$m"; then umount -R "${R:?}/$m"; fi; done; }
# Deletes the work tree only when no host directory is mounted below it.
clean_root() {
	unmounts
	if grep -q " ${R:?}/" /proc/mounts; then echo "still mounted below $R" >&2; exit 1; fi
	rm -rf --one-file-system "${R:?}"
}
trap unmounts EXIT

# --- base system, always fresh so that it has the current security updates ---
clean_root
debootstrap --variant=minbase --components=main,universe noble "$R" "$MIRROR"
cat >"$R/etc/apt/sources.list" <<EOF
deb $MIRROR noble main universe
deb $MIRROR noble-updates main universe
deb $MIRROR noble-security main universe
EOF
printf '#!/bin/sh\nexit 101\n' >"$R/usr/sbin/policy-rc.d"
chmod +x "$R/usr/sbin/policy-rc.d"
mounts
cp /etc/resolv.conf "$R/etc/resolv.conf"
export DEBIAN_FRONTEND=noninteractive
chroot "$R" apt-get update -q
KV=$(chroot "$R" apt-cache depends linux-image-generic | sed -n 's/.*Depends: linux-image-\([0-9].*\)/\1/p' | head -1)
FW=
[ "${FIRMWARE:-1}" = 1 ] && FW="linux-firmware intel-microcode amd64-microcode"
# shellcheck disable=SC2086
chroot "$R" apt-get install -y -q --no-install-recommends \
	"linux-image-$KV" "linux-modules-extra-$KV" $FW initramfs-tools zstd \
	systemd systemd-sysv systemd-resolved systemd-boot udev dbus kmod \
	zfsutils-linux zfs-zed samba samba-vfs-modules smartmontools chrony nftables \
	libnss-extrausers cryptsetup-bin apparmor ca-certificates tzdata \
	libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-mu-4.0.1-0t64 libtss2-tcti-device0t64 \
	iproute2 iputils-ping e2fsprogs dosfstools attr
chroot "$R" apt-get dist-upgrade -y -q
chroot "$R" apt-get clean
unmounts

# --- our software and configuration ---
(cd "$SRC" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$R/usr/bin/immuti" ./cmd/immuti)
cp -a --no-preserve=ownership "$HERE/files/." "$R/"
mkdir -p "$R/usr/share/immuti" "$R/immuti" "$R/efi"
"$R/usr/bin/immuti" keygen -check "$KEY" >"$R/usr/share/immuti/update.pub"
if [ -n "${NOTICE:-}" ]; then echo "$NOTICE" >"$R/usr/share/immuti/notice"; fi
chroot "$R" groupadd -g 990 immuti
chroot "$R" useradd -u 990 -g 990 -r -d /nonexistent -s /usr/sbin/nologin immuti
sed -i -E 's/^(passwd|group|shadow):.*/\1: files extrausers systemd/' "$R/etc/nsswitch.conf"
rm -f "$R/etc/os-release"
cat >"$R/usr/lib/os-release" <<EOF
NAME="Immuti"
ID=immuti
ID_LIKE=ubuntu
PRETTY_NAME="Immuti $VERSION"
VERSION_ID=$VERSION
IMAGE_ID=immuti
IMAGE_VERSION=$VERSION
EOF
ln -s ../usr/lib/os-release "$R/etc/os-release"
ln -sf /var/lib/immuti/guard/samba/smb.conf "$R/etc/samba/smb.conf"
ln -sf /run/systemd/resolve/stub-resolv.conf "$R/etc/resolv.conf"
: >"$R/etc/machine-id" # set per device in the initramfs, see local-bottom/immuti
rm -f "$R/var/lib/dbus/machine-id"
echo immuti >"$R/etc/hostname"
printf '127.0.0.1 localhost immuti\n::1 localhost\n' >"$R/etc/hosts"

# --- no way in: no SSH server, no getty, no rescue shell, no passwords ---
for u in getty@.service serial-getty@.service autovt@.service console-getty.service container-getty@.service \
	rescue.service rescue.target debug-shell.service ctrl-alt-del.target \
	nmbd.service samba-ad-dc.service winbind.service samba.service \
	zfs-import-cache.service zfs-import-scan.service zfs-mount.service zfs-share.service zfs-volume-wait.service zfs-load-key.service \
	apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer fstrim.timer e2scrub_all.timer e2scrub_reap.service motd-news.timer \
	systemd-machine-id-commit.service systemd-timesyncd.service systemd-networkd-wait-online.service systemd-firstboot.service; do
	ln -sf /dev/null "$R/etc/systemd/system/$u"
done
cat >"$R/etc/systemd/system/emergency.service" <<'EOF'
[Unit]
Description=Restart instead of an emergency shell
DefaultDependencies=no
[Service]
ExecStart=/usr/bin/sleep 30
ExecStopPost=/usr/bin/systemctl --force reboot
StandardOutput=journal+console
EOF
chroot "$R" systemctl enable -q immuti-guard immuti immuti-health "immuti-console@tty1" "immuti-console@ttyS0" smbd chrony zfs-zed \
	systemd-networkd systemd-resolved apparmor
chroot "$R" systemctl disable -q nftables # the guard loads the rules
chroot "$R" systemctl set-default -q multi-user.target
chroot "$R" usermod -s /usr/sbin/nologin -p '!*' root
if ls "$R"/usr/sbin/sshd "$R"/usr/bin/sshd 2>/dev/null; then echo "SSH server in image" >&2; exit 1; fi

if [ -n "${TEST_HOOK:-}" ]; then
	echo "*** TEST BUILD, not for production ***" >&2
	"$TEST_HOOK" "$R"
fi

# --- kernel and initramfs ---
KV=$(basename "$(ls -d "$R"/lib/modules/*-generic)")
mounts
sed -i 's/^MODULES=.*/MODULES=most/;s/^COMPRESS=.*/COMPRESS=zstd/' "$R/etc/initramfs-tools/initramfs.conf"
chroot "$R" update-initramfs -c -k "$KV" -b /tmp
unmounts
cp "$R/tmp/initrd.img-$KV" "$OUT/initrd"
cp "$R/boot/vmlinuz-$KV" "$OUT/vmlinuz"

# --- package list for vulnerability checks, then trim ---
chroot "$R" dpkg-query -W >"$OUT/packages.txt"
cp "$OUT/packages.txt" "$R/usr/share/immuti/packages.txt"
rm -rf "${R:?}"/boot/* "${R:?}"/tmp/* "${R:?}"/var/log/*
rm -rf "${R:?}/var/lib/apt" "${R:?}/var/lib/dpkg" "${R:?}/var/cache/apt" "${R:?}/var/cache/debconf"
rm -rf "${R:?}/usr/share/doc" "${R:?}/usr/share/man" "${R:?}/usr/share/info" "${R:?}/usr/share/locale" "${R:?}/etc/apt"
rm -f "${R:?}/usr/sbin/policy-rc.d" "${R:?}/usr/bin/apt" "${R:?}/usr/bin/apt-get" "${R:?}/usr/bin/dpkg"
# Interpreters are only dependencies of maintenance scripts; an intruder must not find them.
rm -rf "${R:?}"/usr/lib/python3* "${R:?}"/usr/bin/python3* "${R:?}"/usr/share/python3* "${R:?}"/usr/bin/perl* "${R:?}/usr/share/perl" "${R:?}/usr/share/perl5"

# --- root image with integrity tree ---
rm -f "$OUT/root.img"
mksquashfs "$R" "$OUT/root.img" -comp zstd -Xcompression-level "${ZLEVEL:-15}" -noappend -quiet -no-progress
SZ=$(stat -c %s "$OUT/root.img")
OFF=$(((SZ + 4095) / 4096 * 4096))
truncate -s "$OFF" "$OUT/root.img"
HASH=$(veritysetup format --data-blocks=$((OFF / 4096)) --hash-offset="$OFF" "$OUT/root.img" "$OUT/root.img" | sed -n 's/^Root hash:[[:space:]]*//p')
echo "root hash $HASH, $((OFF >> 20)) MB"

SIGN=()
if [ -n "${SB_KEY:-}" ]; then SIGN=(--secureboot-private-key "$SB_KEY" --secureboot-certificate "$SB_CERT"); fi
for s in a b; do
	ukify build --linux "$OUT/vmlinuz" --initrd "$OUT/initrd" --os-release "@$R/usr/lib/os-release" --uname "$KV" \
		--stub /usr/lib/systemd/boot/efi/linuxx64.efi.stub "${SIGN[@]}" --output "$OUT/immuti-$s.efi" \
		--cmdline "root=/dev/mapper/root rootfstype=squashfs ro immuti.slot=$s immuti.hash=$HASH immuti.off=$OFF ${CONSOLE:-console=ttyS0,115200 console=tty0} quiet loglevel=3 panic=10 lockdown=integrity module.sig_enforce=1 init_on_alloc=1 slab_nomerge vsyscall=none apparmor=1"
done
"$R/usr/bin/immuti" bundle -dir "$OUT" -version "$VERSION" -key "$KEY" -out "$OUT/immuti-$VERSION.immuti"

# --- disk image: ESP, slot A, slot B, state ---
MB=1048576
ESP=${ESP_MB:-1024} SLOT=${SLOT_MB:-4096} ST=${STATE_MB:-2048}
if [ "$(stat -c %s "$OUT/root.img")" -gt $((SLOT * MB)) ]; then echo "root image does not fit the slot" >&2; exit 1; fi
IMG=$OUT/immuti-$VERSION.img
rm -f "$IMG"
truncate -s $(((ESP + 2 * SLOT + ST + 4) * MB)) "$IMG"
sgdisk -a 2048 -n 1:0:+${ESP}M -t 1:ef00 -c 1:immuti-esp -n 2:0:+${SLOT}M -t 2:8304 -c 2:immuti-root-a \
	-n 3:0:+${SLOT}M -t 3:8304 -c 3:immuti-root-b -n 4:0:+${ST}M -t 4:8310 -c 4:immuti-state "$IMG" >/dev/null
E=$OUT/esp.img
rm -f "$E"
truncate -s ${ESP}M "$E"
mkfs.vfat -F 32 -n IMMUTI "$E" >/dev/null
BOOT=/usr/lib/systemd/boot/efi/systemd-bootx64.efi
if [ -n "${SB_KEY:-}" ]; then
	sbsign --key "$SB_KEY" --cert "$SB_CERT" --output "$OUT/boot.efi" $BOOT
	BOOT=$OUT/boot.efi
fi
mmd -i "$E" ::/EFI ::/EFI/BOOT ::/EFI/Linux ::/loader
mcopy -i "$E" "$BOOT" ::/EFI/BOOT/BOOTX64.EFI
printf 'timeout 0\neditor no\nauto-firmware no\n' >"$OUT/loader.conf"
mcopy -i "$E" "$OUT/loader.conf" ::/loader/loader.conf
mcopy -i "$E" "$OUT/immuti-a.efi" "::/EFI/Linux/immuti_${VERSION}_a.efi"
S=$OUT/state.img
rm -f "$S"
truncate -s ${ST}M "$S"
mkfs.ext4 -q -L immuti-state -d "$R/var" "$S"
dd if="$E" of="$IMG" bs=1M seek=1 conv=notrunc,sparse status=none
dd if="$OUT/root.img" of="$IMG" bs=1M seek=$((1 + ESP)) conv=notrunc,sparse status=none
dd if="$S" of="$IMG" bs=1M seek=$((1 + ESP + 2 * SLOT)) conv=notrunc,sparse status=none
rm -f "$E" "$S"
clean_root
(cd "$OUT" && sha256sum "$(basename "$IMG")" "immuti-$VERSION.immuti" >SHA256SUMS)
ls -lh "$IMG" "$OUT/immuti-$VERSION.immuti"
