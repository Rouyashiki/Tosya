#!/usr/bin/env bash
# Check that a device's uname -r maps to the KMI the module was built for.
set -eu
cd "$(dirname "$0")/.."

installer=${KMI_INSTALLER:-module/customize.sh}
[ -r "$installer" ] || { echo "Missing KMI installer: $installer (set KMI_INSTALLER)" >&2; exit 1; }
ko_dir=${KO_DIR:-build/ko}
if [ -z "${TMPDIR:-}" ]; then
  mkdir -p build
  export TMPDIR="$PWD/build"
else
  mkdir -p "$TMPDIR"
fi
stage=$(mktemp -d "$TMPDIR/kmi-map.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/ko"
if compgen -G "$ko_dir/*_arm64_tosya.ko" >/dev/null; then
  for module in "$ko_dir"/*_arm64_tosya.ko; do
    : >"$stage/ko/${module##*/}"
  done
else
  for kmi in android12-5.10 android13-5.10 android13-5.15 android14-5.15 \
    android14-6.1 android15-6.6 android16-6.12 android17-6.18-kg5 android17-6.18-kg6; do
    : >"$stage/ko/${kmi}_arm64_tosya.ko"
  done
fi

# Exercise the automatic mapping with the modules available in this build.
export MODPATH="$stage"
sed -n '/^kmi_from_uname()/,/^}/p' "$installer" >"$stage/selector.sh"
# shellcheck source=/dev/null
. "$stage/selector.sh"
declare -F kmi_from_uname >/dev/null || { echo 'Missing kmi_from_uname' >&2; exit 1; }

fail=0
check() {
  CASE=$1 desired=$2
  got=$(kmi_from_uname "$CASE") || got=""
  [ "$got" = "$desired" ] || { echo "FAIL $CASE -> '$got', wanted '$desired'"; fail=1; return; }
  if [ -f "$stage/ko/${got}_arm64_tosya.ko" ]; then
    echo "ok   $CASE -> $got (in the zip)"
  else
    echo "ok   $CASE -> ${got:-unknown} (manual selection required)"
  fi
}

check "5.10.198-android13-8-g1234-ab"                       android13-5.10
check "5.15.149-android13-11-g1-ab"                        android13-5.15
check "5.15.167-android14-12-g1-ab"                        android14-5.15
check "6.1.138-android14-11-g0c3559bcd85-ab14529422"       android14-6.1
check "6.6.30-android15-8-g1-ab"                           android15-6.6
check "6.12.23-android16-6-g1-ab"                          android16-6.12
check "6.18.1-android17-5-g1-ab"                           android17-6.18-kg5
check "6.18.32-android17-5-g0123456789ab-4k"                android17-6.18-kg5
check "6.18.65-android17-6-gabcdef012345"                   android17-6.18-kg6
check "6.18.32-android17-0"                                 android17-6.18-kg5
check "6.18.65-android17-10"                                android17-6.18-kg6
check "6.18.65-android17"                                   android17-6.18-kg6
check "6.18.65-android17-custom"                            android17-6.18-kg6
check "6.18.65-android17-4k-gabcdef"                        android17-6.18-kg6
check "6.18.32-android17-5rc1"                              android17-6.18-kg6
check "6.18.32-android17-4-4k"                              android17-6.18-kg5
check "5.10.198-android12-9-g1-ab"                         android12-5.10
check "4.19.191-g1234ab"                                    ""
check "custom-android14"                                    ""

env_bin="$(command -v env)"
sed "s|/system/bin/env -i PATH=/system/bin:/system/xbin|$env_bin|g" "$installer" >"$stage/customize.sh"

# Build one verified test ZIP with three KMI modules and stub Viola/sync binaries.
pkg="$stage/pkg"
mkdir -p "$pkg/ko" "$pkg/bin"
cp "$stage/customize.sh" "$pkg/customize.sh"
cp module/verify.sh module/cleanup.sh module/module.prop "$pkg/"
printf '#!/bin/sh\nexit 0\n' >"$pkg/bin/viola"
printf '#!/bin/sh\nexit 1\n' >"$pkg/bin/tosya-sync"
for kmi in android13-5.15 android14-5.15 android14-6.1; do
  echo "$kmi" >"$pkg/ko/${kmi}_arm64_tosya.ko"
done
python3 scripts/module_checksums.py "$pkg" >/dev/null
test_zip="$stage/test-module.zip"
python3 - "$pkg" "$test_zip" <<'PY'
import pathlib, sys, zipfile
root = pathlib.Path(sys.argv[1])
with zipfile.ZipFile(sys.argv[2], "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for p in sorted(root.rglob("*")):
        if p.is_file():
            zf.writestr(p.relative_to(root).as_posix(), p.read_bytes())
PY

cat >"$stage/install.sh" <<'EOF'
uname() { if [ "$1" = -m ]; then echo aarch64; else echo "$RELEASE"; fi; }
ui_print() { echo "$*"; }
abort() { echo "$*"; exit 42; }
set_perm_recursive() { :; }
timeout() {
  [ "$1" -gt 0 ] && [ "$1" -le 120 ] && [ "$2" = getevent ] || exit 2
  shift
  "$@"
}
getevent() {
  [ "$*" = "-qlc 1" ] || exit 2
  read -r event || exit 124
  echo "$event"
}
. "$1"
EOF

install_case() {
  local release=$1 expected=$2 rc=0
  shift 2
  MODPATH=$(mktemp -d "$stage/install.XXXXXXXX")
  TOSYA_ADB_DIR="$stage/adb"
  mkdir -p "$TOSYA_ADB_DIR"
  printf '%s\n' "$@" | \
    RELEASE="$release" MODPATH="$MODPATH" ZIPFILE="$test_zip" TMPDIR="$stage" \
    TOSYA_ADB_DIR="$TOSYA_ADB_DIR" \
    sh -eu "$stage/install.sh" "$stage/customize.sh" >"$MODPATH/log" 2>&1 || rc=$?
  if [ -z "$expected" ]; then
    if [ "$rc" -ne 42 ] || [ -e "$MODPATH/state/selected_kmi" ]; then
      cat "$MODPATH/log"; echo "FAIL $release: expected abort before installation"; exit 1
    fi
  else
    local surviving
    surviving=$(find "$MODPATH/ko" -maxdepth 1 -type f -name '*_arm64_tosya.ko' | wc -l)
    if [ "$rc" -ne 0 ] || [ "$(cat "$MODPATH/state/selected_kmi")" != "$expected" ] ||
       [ "$surviving" -ne 1 ] || [ "$(cat "$MODPATH/ko/${expected}_arm64_tosya.ko")" != "$expected" ]; then
      cat "$MODPATH/log"; echo "FAIL $release: expected only $expected"; exit 1
    elif [ "$#" -gt 0 ] && ! grep -Fxq -- "- KMI: $expected" "$MODPATH/log"; then
      cat "$MODPATH/log"; echo "FAIL $release: selected KMI was never shown"; exit 1
    fi
  fi
  echo "ok   install $release -> ${expected:-aborted}"
}

up="/dev/input/event1: EV_KEY KEY_VOLUMEUP DOWN"
down="/dev/input/event1: EV_KEY KEY_VOLUMEDOWN DOWN"
install_case "5.15.167-android14-12" android14-5.15
install_case "6.1.138-custom" android14-6.1
install_case "" android13-5.15 "$down"
install_case "5.15.167-custom" android14-5.15 "EV_KEY KEY_VOLUMEDOWN UP" "EV_KEY KEY_POWER DOWN" \
  "$up" "EV_KEY KEY_VOLUMEUP REPEAT" "EV_KEY KEY_VOLUMEUP UP" "$down"
install_case "unrecognizable" android13-5.15 "$up" "$up" "$up" "$down"
install_case "6.1.138-android99" android14-6.1 "$up" "$up" "$down"
install_case "5.15.167-custom" "" "$up"
install_case "unrecognizable" "" ""
exit $fail
