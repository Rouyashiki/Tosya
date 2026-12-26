#!/usr/bin/env bash
# Check that a device's uname -r maps to the KMI the module was built for.
set -eu
umask 022
cd "$(dirname "$0")/.."

installer=${KMI_INSTALLER:-module/customize.sh}
[ -r "$installer" ] || { echo "Missing KMI installer: $installer (set KMI_INSTALLER)" >&2; exit 1; }
ko_dir=${KO_DIR:-build/ko}
if [ -z "${TMPDIR:-}" ]; then
  _had_build=false
  [ -d build ] && _had_build=true
  mkdir -p build
  _probe=$(mktemp -d "$PWD/build/chmod-probe.XXXXXXXX")
  chmod 0700 "$_probe" 2>/dev/null || true
  if [ "$(stat -c '%a' "$_probe" 2>/dev/null || true)" = "700" ]; then
    export TMPDIR="$PWD/build"
    rmdir "$_probe"
  else
    export TMPDIR="/tmp"
    rmdir "$_probe"
    [ "$_had_build" = true ] || rmdir build 2>/dev/null || true
  fi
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
  [ "$1" -gt 0 ] && [ "$1" -le 120 ] &&
    { [ "$2" = getevent ] || [ "$2" = settings ]; } || exit 2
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

perm_case() {
  local label=$1 init_mode=$2 mgr_env=$3 expect_rc=$4 expect_mode=$5 rc=0
  shift 5
  local case_modpath case_adb
  case_modpath=$(mktemp -d "$stage/perm-mod.XXXXXXXX")
  case_adb=$(mktemp -d "$stage/perm-adb.XXXXXXXX")
  if [ "$init_mode" = "symlink" ]; then
    mkdir -p "$case_adb/real_modules"
    ln -s "$case_adb/real_modules" "$case_adb/modules"
  else
    mkdir -p "$case_adb/modules"
    chmod "$init_mode" "$case_adb/modules"
  fi
  if [ "$mgr_env" = "apd-bin" ]; then
    mkdir -p "$case_adb/ap/bin"
    printf '#!/bin/sh\nexit 0\n' >"$case_adb/ap/bin/apd"
    chmod 0755 "$case_adb/ap/bin/apd"
  fi
  printf '%s\n' "$@" | \
    env SYSTEM_LANG="${PERM_LANG:-}" RELEASE="5.15.167-android14-12" \
    MODPATH="$case_modpath" ZIPFILE="$test_zip" \
    TMPDIR="$stage" TOSYA_ADB_DIR="$case_adb" \
    KSU="$([ "$mgr_env" = "ksu" ] && echo true || true)" \
    APATCH="$([ "$mgr_env" = "apatch" ] && echo true || true)" \
    sh -eu "$stage/install.sh" "$stage/customize.sh" >"$case_modpath/log" 2>&1 || rc=$?
  if [ "$rc" -ne "$expect_rc" ]; then
    cat "$case_modpath/log"
    echo "FAIL perm_case($label): rc=$rc, expected $expect_rc"
    exit 1
  fi
  if [ "$expect_rc" -ne 0 ]; then
    if [ -e "$case_modpath/state/selected_kmi" ] || [ -e "$case_adb/service.d/.tosyacleanup.sh" ]; then
      cat "$case_modpath/log"
      echo "FAIL perm_case($label): side effects created before abort"
      exit 1
    fi
  fi
  if [ -n "$expect_mode" ]; then
    local actual_mode
    actual_mode=$(stat -c '%a' "$case_adb/modules")
    if [ "$actual_mode" != "$expect_mode" ]; then
      cat "$case_modpath/log"
      echo "FAIL perm_case($label): modules mode=$actual_mode, expected $expect_mode"
      exit 1
    fi
  fi
  echo "ok   perm_case $label"
}

perm_case "0755-accepted-without-prompt" 0755 ksu 0 755
perm_case "0700-accepted-without-prompt" 0700 apatch 0 700
perm_case "0777-repaired-to-0755-on-ksu" 0777 ksu 0 755 "$up"
perm_case "0055-repaired-to-0755-on-ksu" 0055 ksu 0 755 "$up"
perm_case "2775-repaired-to-0755-on-magisk" 2775 magisk 0 755 "EV_KEY KEY_POWER DOWN" "$up"
perm_case "0777-repaired-to-0700-on-apatch-env" 0777 apatch 0 700 "$up"
perm_case "0777-repaired-to-0700-on-apd-bin" 0777 apd-bin 0 700 "$up"
perm_case "0777-aborted-on-volumedown" 0777 ksu 42 777 "EV_KEY KEY_VOLUMEUP UP" "$down"
perm_case "0777-aborted-on-timeout" 0777 ksu 42 777 ""
perm_case "symlink-modules-rejected" symlink ksu 42 ""

# Verify settings error output on stdout does not mask ro.product.locale fallback.
locale_fallback_mod=$(mktemp -d "$stage/perm-mod.XXXXXXXX")
locale_fallback_adb=$(mktemp -d "$stage/perm-adb.XXXXXXXX")
mkdir -p "$locale_fallback_adb/modules"
chmod 0777 "$locale_fallback_adb/modules"
cat >"$stage/install-locale-fallback.sh" <<'EOF'
getprop() {
  case "$1" in
    ro.product.locale) echo "zh-CN" ;;
    *) echo "" ;;
  esac
}
settings() {
  printf 'Exception\nzh-Bad!\n'
  return 0
}
. "$stage/install.sh" "$1"
EOF
printf '%s\n' "$up" | \
  env SYSTEM_LANG="" BOOTMODE=true RELEASE="5.15.167-android14-12" \
  MODPATH="$locale_fallback_mod" ZIPFILE="$test_zip" \
  TMPDIR="$stage" TOSYA_ADB_DIR="$locale_fallback_adb" KSU=true stage="$stage" \
  sh -eu "$stage/install-locale-fallback.sh" "$stage/customize.sh" >"$locale_fallback_mod/log" 2>&1
grep -q '已将 .* 权限从 0777 修复为 0755' "$locale_fallback_mod/log" || {
  cat "$locale_fallback_mod/log"
  echo "FAIL settings stdout error masked ro.product.locale=zh-CN fallback"
  exit 1
}
echo "ok   locale_fallback settings-error-to-ro.product.locale"

# Verify root uid=0 context also catches non-root-owned modules dir (e.g. uid=2000 0755) and runs chown -h 0:0.
owner_mod=$(mktemp -d "$stage/perm-mod.XXXXXXXX")
owner_adb=$(mktemp -d "$stage/perm-adb.XXXXXXXX")
mkdir -p "$owner_adb/modules"
chmod 0755 "$owner_adb/modules"
echo 2000 >"$stage/fake_uid"
cat >"$stage/install-owner.sh" <<'EOF'
id() { [ "${1:-}" = "-u" ] && echo 0 || command id "$@"; }
chown() {
  [ "$1" = "-h" ] && [ "$2" = "0:0" ] && [ "$3" = "$TOSYA_ADB_DIR/modules" ] || exit 2
  echo 0 >"$stage/fake_uid"
}
real_stat=$(command -v stat)
stat() {
  if [ "${1:-}" = "-c" ] && [ "${2:-}" = "%u" ] && [ "${3:-}" = "$TOSYA_ADB_DIR/modules" ]; then
    cat "$stage/fake_uid"
    return 0
  fi
  "$real_stat" "$@"
}
. "$stage/install.sh" "$1"
EOF
printf '%s\n' "$up" | \
  env SYSTEM_LANG="zh-CN" RELEASE="5.15.167-android14-12" \
  MODPATH="$owner_mod" ZIPFILE="$test_zip" \
  TMPDIR="$stage" TOSYA_ADB_DIR="$owner_adb" KSU=true stage="$stage" \
  sh -eu "$stage/install-owner.sh" "$stage/customize.sh" >"$owner_mod/log" 2>&1
[ "$(cat "$stage/fake_uid")" = "0" ] &&
  grep -q 'uid=2000, mode=0755 修复为 0:0 0755' "$owner_mod/log" || {
  cat "$owner_mod/log"
  echo "FAIL non-root modules owner was not detected and repaired under uid=0"
  exit 1
}
echo "ok   owner_repair non-root-uid-repaired-to-root"
exit $fail
