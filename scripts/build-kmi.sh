#!/usr/bin/env bash
# Shared by CMake and CI; all Kbuild output stays in this KMI's staging directory.
# Usage: build-kmi.sh KMI DDK_CLANG STAGE OUTPUT_KO [DEBUG=0]
set -euo pipefail
if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  echo "usage: $0 KMI DDK_CLANG STAGE OUTPUT_KO [DEBUG=0]" >&2
  exit 2
fi
repo=$(cd "$(dirname "$0")/.." && pwd)
kmi=$1
compiler=$2
stage=$3
output=$4
debug=${5:-0}
ddk=${DDK_ROOT:-/opt/ddk}
base_kmi=${kmi%-kg[0-9]*}
case "$kmi" in
  android12-5.10) kmi_id=1 ;;
  android13-5.10) kmi_id=2 ;;
  android13-5.15) kmi_id=3 ;;
  android14-5.15) kmi_id=4 ;;
  android14-6.1) kmi_id=5 ;;
  android15-6.6) kmi_id=6 ;;
  android16-6.12) kmi_id=7 ;;
  android17-6.18-kg5) kmi_id=8 ;;
  android17-6.18-kg6) kmi_id=9 ;;
  *) echo "unsupported KMI: $kmi" >&2; exit 2 ;;
esac
viola_build_dir=${VIOLA_BUILD_DIR:-$repo/build/viola}
if [ "${TOSYA_QEMU_UNAUTH_TEST:-0}" != "1" ]; then
  test -s "$viola_build_dir/viola_build.h" || {
    echo "missing $viola_build_dir/viola_build.h; run scripts/viola.py prepare and loader first" >&2
    exit 1
  }
  test -s "$viola_build_dir/viola_loader.h" || {
    echo "missing $viola_build_dir/viola_loader.h; run scripts/viola.py loader first" >&2
    exit 1
  }
fi
if [ -f "$ddk/kdir/$kmi/Makefile" ]; then
  kdir="$ddk/kdir/$kmi"
elif [ -n "${KDIR:-}" ] && [ -f "$KDIR/Makefile" ] && { [ "$(basename "$KDIR")" = "$kmi" ] || [ "$(basename "$KDIR")" = "$base_kmi" ]; }; then
  kdir="$KDIR"
else
  kdir="$ddk/kdir/$base_kmi"
fi
clang_bin="$ddk/clang/$compiler/bin"
test -f "$kdir/Makefile" || { echo "missing kernel tree: $kdir" >&2; exit 1; }
test -x "$clang_bin/clang" || { echo "missing DDK compiler: $clang_bin/clang" >&2; exit 1; }
test -x "$clang_bin/llvm-strip" || { echo "missing DDK strip: $clang_bin/llvm-strip" >&2; exit 1; }
mkdir -p "$stage" "$(dirname "$output")"
stage=$(cd "$stage" && pwd)
for item in "$repo"/src/*; do
  ln -sfn "$item" "$stage/$(basename "$item")"
done
args=(
  -C "$kdir"
  ARCH=arm64
  LLVM=1
  CROSS_COMPILE=aarch64-linux-gnu-
  "M=$stage"
  "VIOLA_SHARED_DIR=$repo/shared/viola"
  "VIOLA_BUILD_DIR=$viola_build_dir"
  "VIOLA_KMI_ID=$kmi_id"
)
# New Kbuild can inherit KBUILD_EXTMOD_OUTPUT; explicitly keep 6.18 output local.
case "$kmi" in
  android17-6.18 | android17-6.18-*)
    args+=("MO=$stage")
    ;;
esac
kcflags=()
if [ "$debug" = 1 ]; then
  kcflags+=(-DTOSYA_DEBUG_ALWAYS=1)
fi
if [ "${TOSYA_QEMU_UNAUTH_TEST:-0}" = "1" ]; then
  kcflags+=(-DTOSYA_QEMU_UNAUTH_TEST=1)
fi
if [ "${#kcflags[@]}" -gt 0 ]; then
  args+=("KCFLAGS=${kcflags[*]}")
fi
if [ -n "${TOSYA_KBUILD_JOBS:-}" ]; then
  args+=("-j$TOSYA_KBUILD_JOBS")
fi
PATH="$clang_bin:$PATH" "${TOSYA_KBUILD_MAKE:-make}" "${args[@]}" modules
"$clang_bin/llvm-strip" -d "$stage/tosya.ko"
python3 "$repo/scripts/check-scs.py" --kmi "$kmi" "$stage/tosya.ko"
cp "$stage/tosya.ko" "$output"
