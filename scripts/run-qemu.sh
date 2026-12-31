#!/usr/bin/env bash
# The module, in a real kernel, on the architecture it is built for.
#
# The host tests run the sources through a compiler; this runs the built module through a kernel. It
# is the only place the inline hooks are exercised for real: the trampolines they write and the
# pauth stubs they choose are arm64 instructions, and a GKI kernel is what will execute them.
#
#   The DDK ships a vmlinux per KMI, and it is a position independent ELF: qemu cannot load that as
#   a kernel image, so it is taken out to the flat Image the arm64 boot protocol asks for. The
#   initramfs is one static init that mounts proc and sys, loads the module, drives its netlink
#   family the way the userspace half does, and powers the machine off.
#
#   The disk is part of the test, not a convenience: a record meeting an inode needs a file whose
#   number a second look would find again, and the initramfs filesystem hands numbers out from a
#   counter. It is a GPT image with a labelled partition and ext4 inside, attached as an nvme
#   namespace -- GKI carries nvme and no virtio block driver -- off a root port of its own, with the
#   iommu out of the way, which is what lets the kernel read the table at all.
#
#   scripts/run-qemu.sh [kmi]        default: android14-6.1
#   TOSYA_CMDLINE=tosya.netlink scripts/run-qemu.sh [kmi]  # Netlink checks only
set -euo pipefail
cd "$(dirname "$0")/.."

kmi=${1:-android14-6.1}
ddk=${DDK_ROOT:-/opt/ddk}
cc=${ARM_CC:-aarch64-linux-gnu-gcc}
qemu=${ARM_QEMU_SYS:-qemu-system-aarch64}
objcopy=${ARM_OBJCOPY:-aarch64-linux-gnu-objcopy}
cpu=${TOSYA_QEMU_CPU:-max}

for t in "$cc" "$qemu" "$objcopy"; do
  command -v "$t" >/dev/null || { echo "missing $t" >&2; exit 1; }
done

export TMPDIR="${TOSYA_QEMU_TMPDIR:-$PWD/build/qemu}"
mkdir -p "$TMPDIR"
root=$(mktemp -d "$TMPDIR/run.XXXXXXXX")
trap 'rm -rf "$root"' EXIT
ko=${TOSYA_QEMU_KO:-build/ko/${kmi}_arm64_tosya.ko}
[ -f "$ko" ] || { echo "no $ko -- build the module first" >&2; exit 1; }
if ! grep -aq 'description=tosya (QEMU-TEST-ONLY)' "$ko"; then
  echo "$ko requires Viola loader authentication; rebuild with TOSYA_QEMU_UNAUTH_TEST=1 for QEMU initramfs" >&2
  exit 1
fi

mkdir -p "$root/root"
"$cc" -static -O1 -g -std=gnu2x -o "$root/root/init" scripts/qemu/init.c
cp "$ko" "$root/root/tosya.ko"
( cd "$root/root" && find . | cpio -o -H newc --quiet > "../initramfs.cpio" )
if [ -n "${TOSYA_QEMU_IMAGE:-}" ]; then
  cp -f "$TOSYA_QEMU_IMAGE" "$root/Image"
else
  "$objcopy" -O binary "$ddk/kdir/$kmi/vmlinux" "$root/Image"
fi

cmdline=${TOSYA_CMDLINE:-}
netlink_only=false
case " ${cmdline//[[:space:]]/ } " in
  *' tosya.netlink '*)
    netlink_only=true
    expected='init: netlink done, 0 errors'
    ;;
  *' tosya.sc '*) expected='sc: done' ;;
  *) expected='init: done, 0 errors' ;;
esac
img=$root/apks.img
if ! "$netlink_only"; then
  truncate -s 64M "$img"
  sgdisk -Z -n 1:2048:0 -c 1:userdata -t 1:8300 "$img" >/dev/null
  mke2fs -q -t ext4 -O ^orphan_file,^metadata_csum_seed,^64bit,^metadata_csum -I 256 -b 4096 \
    -E offset=$((2048 * 512)) -F "$img" 12288
fi

echo "== $kmi, 8 cpus ($cpu), $(stat -c%s "$root/Image") byte image"
# Deterministic timing: every instruction costs the same virtual time, the clock the guest reads is driven by
# that count instead of the host's, and TCG runs in one thread so the same boot does the same count twice.
extra=()
if [ -n "${TOSYA_QEMU_ICOUNT:-}" ]; then
  extra=(-accel "tcg,thread=single" -icount "shift=${TOSYA_QEMU_ICOUNT},sleep=off" -rtc clock=vm)
fi
extra+=(-nic none)
disk_args=()
if "$netlink_only"; then
  # Generic Netlink is local to the guest and needs no disk.
  :
elif grep -q '^CONFIG_BLK_DEV_NVME=y$' "$ddk/kdir/$kmi/.config" 2>/dev/null; then
  nvme_ns="nvme-ns,drive=hd_user,bus=nvme_ctrl0,nsid=1,uuid=12345678-1234-1234-1234-123456789abc,eui64=0x0011223344556677"
  case "$("$qemu" -device nvme-ns,help 2>&1 || true)" in
    *nguid=*) nvme_ns+=",nguid=12345678123412341234123412341234" ;;
  esac
  disk_args=(
    -device pcie-root-port,id=pcie_port1,chassis=1,slot=1
    -device nvme,id=nvme_ctrl0,serial=nvme-123456,bus=pcie_port1
    -drive "file=$img,if=none,id=hd_user,format=raw,file.locking=off"
    -device "$nvme_ns"
  )
else
  disk_args=(
    -device qemu-xhci,id=xhci
    -drive "file=$img,if=none,id=hd_user,format=raw,file.locking=off"
    -device usb-storage,bus=xhci.0,drive=hd_user
  )
fi
timeout 900 "$qemu" -M virt,gic-version=3,iommu=none -cpu "$cpu" -smp 8 -m 2048 "${extra[@]}" \
  -kernel "$root/Image" -initrd "$root/initramfs.cpio" \
  "${disk_args[@]}" \
  -append "console=ttyAMA0,115200 rdinit=/init loglevel=7 $cmdline" \
  -nographic -no-reboot < /dev/null | tee "$root/console.log"

# A clean shutdown or a success marker from a different mode is insufficient.
if ! grep -aFxq -e "$expected" -e "$expected"$'\r' "$root/console.log"; then
  echo "Missing guest success marker: $expected" >&2
  exit 1
fi
