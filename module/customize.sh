#!/system/bin/sh
SKIPUNZIP=0

ui_print "- Tosya (kernel module + tosya-sync)"

_arch="$(uname -m)"
[ "$_arch" = "aarch64" ] || abort "! Unsupported architecture: $_arch (arm64 only)"

_adb_dir="${TOSYA_ADB_DIR:-/data/adb}"
_proc_modules="${TOSYA_PROC_MODULES:-/proc/modules}"
_proc_config="${TOSYA_PROC_CONFIG:-/proc/config.gz}"
_sys_module_dir="${TOSYA_SYS_MODULE_DIR:-/sys/module}"

fgetpriority_builtin() {
  [ -r "$_proc_config" ] || return 1
  if command -v gzip >/dev/null 2>&1; then
    gzip -dc "$_proc_config" 2>/dev/null | grep -qx 'CONFIG_FGETPRIORITY=y'
  elif command -v zcat >/dev/null 2>&1; then
    zcat "$_proc_config" 2>/dev/null | grep -qx 'CONFIG_FGETPRIORITY=y'
  else
    return 1
  fi
}

fgetpriority_loaded() {
  { [ -r "$_proc_modules" ] && grep -Eq '^fgetpriority[[:space:]]' "$_proc_modules" 2>/dev/null; } ||
    [ -d "$_sys_module_dir/fgetpriority" ]
}

fgetpriority_module_enabled() {
  for _fgp_dir in "$_adb_dir/modules/fgetpriority" "$_adb_dir/modules_update/fgetpriority"; do
    if [ -d "$_fgp_dir" ] && [ ! -e "$_fgp_dir/disable" ] && [ ! -L "$_fgp_dir/disable" ] &&
      [ ! -e "$_fgp_dir/remove" ] && [ ! -L "$_fgp_dir/remove" ]; then
      return 0
    fi
  done
  return 1
}

if fgetpriority_builtin; then
  abort "! Conflict: running kernel has CONFIG_FGETPRIORITY=y built in, which is incompatible with Tosya."
fi
if fgetpriority_module_enabled; then
  abort "! Conflict: fgetpriority is enabled and incompatible with Tosya. Disable or remove fgetpriority and reboot before installing Tosya."
fi
_fgetpriority_live=false
if fgetpriority_loaded; then
  _fgetpriority_live=true
  ui_print "! Conflict: fgetpriority is still loaded in the running kernel; a full reboot is required before Tosya can load."
fi

# 6.1.138-android14-11-g0c3559bcd85-ab14529422 -> android14-6.1
# 6.18.32-android17-5-g0123456789ab -> android17-6.18-kg5
# 6.18.65-android17-6-gabcdef012345 -> android17-6.18-kg6
kmi_from_uname() {
  _r="$1"
  _branch="$(printf '%s\n' "$_r" | grep -oE 'android[0-9]+' | tail -n1)"
  _ver="$(printf '%s\n' "$_r" | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"
  [ -n "$_ver" ] || return 1

  if [ -n "$_branch" ]; then
    _kmi="${_branch}-${_ver}"
    if [ "$_kmi" = "android17-6.18" ]; then
      _after="${_r##*"${_branch}"}"
      _gen=""
      case "$_after" in
      -*)
        _gen="${_after#-}"
        _gen="${_gen%%-*}"
        ;;
      esac
      case "$_gen" in
      "" | *[!0-9]*)
        _kmi="${_kmi}-kg6"
        ;;
      *)
        if [ "$_gen" -lt 6 ]; then
          _kmi="${_kmi}-kg5"
        else
          _kmi="${_kmi}-kg6"
        fi
        ;;
      esac
    fi
    echo "$_kmi"
    return
  fi

  # A release without an Android branch can still identify a unique module.
  _only=""
  for _ko in "$MODPATH"/ko/*-"$_ver"_arm64_tosya.ko "$MODPATH"/ko/*-"$_ver"-*_arm64_tosya.ko; do
    [ -f "$_ko" ] || continue
    [ -z "$_only" ] || return 1
    _only="${_ko##*/}"
  done
  [ -n "$_only" ] || return 1
  echo "${_only%_arm64_tosya.ko}"
}

select_kmi() {
  set --
  for _ko in "$MODPATH"/ko/*_arm64_tosya.ko; do
    [ -f "$_ko" ] || continue
    _name="${_ko##*/}"
    set -- "$@" "${_name%_arm64_tosya.ko}"
  done
  [ "$#" -gt 0 ] || abort "! No kernel modules in this package"
  if ! command -v getevent >/dev/null 2>&1 || ! command -v timeout >/dev/null 2>&1; then
    abort "! KMI selection requires getevent and timeout"
  fi

  ui_print "- Select your kernel KMI (120s timeout)"
  ui_print "- Volume Up: next (wraps), Volume Down: confirm"
  _deadline=0
  while :; do
    # Ignore touch and key-up events without extending the wait for a press.
    read -r _uptime _ < /proc/uptime || return 1
    _now=${_uptime%%.*}
    if [ "$_deadline" -eq 0 ]; then
      ui_print "- KMI: $1"
      _deadline=$((_now + 120))
    fi
    [ "$_now" -lt "$_deadline" ] || return 1
    _event="$(timeout "$((_deadline - _now))" getevent -qlc 1 2>/dev/null)" || return 1
    case "$_event" in
      *KEY_VOLUMEUP*DOWN*)
        set -- "$@" "$1"
        shift
        _deadline=0
        ;;
      *KEY_VOLUMEDOWN*DOWN*)
        KMI="$1"
        return 0
        ;;
      "") return 1 ;;
    esac
  done
}

_release="$(uname -r 2>/dev/null)" || _release=""
if ! KMI="$(kmi_from_uname "$_release")" || [ ! -f "$MODPATH/ko/${KMI}_arm64_tosya.ko" ]; then
  ui_print "! No unique KMI match for ${_release:-unknown kernel} (parsed: ${KMI:-unknown})"
  select_kmi || abort "! Volume-key input failed or timed out after 120 seconds"
fi

mkdir -p "$MODPATH/state" || abort "! Cannot create module state directory"
cp -f "$MODPATH/ko/${KMI}_arm64_tosya.ko" "$MODPATH/ko/tosya.ko" ||
  abort "! Cannot install kernel module for $KMI"
echo "$KMI" > "$MODPATH/state/selected_kmi" || abort "! Cannot save selected KMI"
rm -f "$MODPATH"/ko/*_arm64_tosya.ko || abort "! Cannot remove unused kernel modules"
ui_print "- Selected ${KMI}_arm64_tosya.ko for ${_release:-unknown kernel}"

set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in "$MODPATH"/*.sh; do
  [ -f "$f" ] && chmod 0755 "$f"
done
if [ -f "$MODPATH/module.prop" ]; then
  [ ! -L "$MODPATH/module.prop" ] && [ -f "$MODPATH/cleanup.sh" ] && [ ! -L "$MODPATH/cleanup.sh" ] ||
    abort "! Invalid module metadata or cleanup script"
  rm -f "$MODPATH/module.prop.orig" &&
    cp "$MODPATH/module.prop" "$MODPATH/module.prop.orig" &&
    chmod 0644 "$MODPATH/module.prop.orig" ||
    abort "! Cannot save original module description"
  sh "$MODPATH/cleanup.sh" --install-hook ||
    abort "! Cannot install module cleanup hook"
fi
[ -d "$MODPATH/bin" ] && chmod 0755 "$MODPATH"/bin/*
[ -f "$MODPATH/ko/tosya.ko" ] && chmod 0644 "$MODPATH/ko/tosya.ko"

_apd=""
[ -x /data/adb/apd ] && _apd="/data/adb/apd"
[ -z "$_apd" ] && [ -x /data/adb/ap/bin/apd ] && _apd="/data/adb/ap/bin/apd"
_ksud=""
[ -x /data/adb/ksud ] && _ksud="/data/adb/ksud"
[ -z "$_ksud" ] && [ -x /data/adb/ksu/bin/ksud ] && _ksud="/data/adb/ksu/bin/ksud"

if [ "${APATCH:-}" = "true" ]; then
  _mgr="APatch"
elif [ "${KSU:-}" = "true" ]; then
  _mgr="KernelSU"
elif [ -n "$_ksud" ]; then
  _mgr="KernelSU"
elif [ -n "$_apd" ]; then
  _mgr="APatch"
else
  _mgr="Magisk"
fi

if [ "$_mgr" = "APatch" ]; then
  if [ -n "$_apd" ] && "$_apd" insmod --help >/dev/null 2>&1; then
    _loader_name="apd insmod"
  else
    abort "! This APatch build lacks 'apd insmod'; upgrade APatch first"
  fi
elif [ "$_mgr" = "KernelSU" ]; then
  _loader_name="ksud insmod"
else
  _loader_name="insmod"
  ui_print "! Note: plain insmod has no kallsyms/vermagic relocation; KernelSU or APatch is recommended."
fi
ui_print "- Root manager: $_mgr (loader: $_loader_name)"

if [ -d /data/adb/modules/hma-uidfake ] && [ ! -f /data/adb/modules/hma-uidfake/disable ]; then
  ui_print "! Note: legacy hma-uidfake is still enabled; disable it before rebooting."
fi

# KernelSU can still fall back to a reboot after customize.sh returns. Keep
# the live daemon running and preserve its flock across the directory swap.
prepare_sync_update() {
  _lock="$_live/state/sync.lock"
  [ "${KSU_HAS_HOT_INSTALL:-}" = true ] || return 1
  # Test the callback's exact flock operation on an uncontended staged file.
  flock -n 9 9< "$MODPATH/bin/tosya-sync" 2>/dev/null || return 1
  [ ! -L "$_lock" ] || return 1
  if [ ! -e "$_lock" ]; then
    (umask 077; : >> "$_lock") || return 1
  fi
  # A running pre-handoff daemon only writes PID and sequence number.
  # The callback checks again after the swap in case the PID was being rewritten.
  if [ -f "$_lock" ] && read -r _pid _seq _protocol < "$_lock"; then
    case "$_pid" in
      "" | *[!0-9]*) ;;
      *) [ "$_protocol" = apks-v1 ] || return 1 ;;
    esac
  fi
  [ -f "$_lock" ] || return 1
  # A free, empty lock allows the replacement to check for an empty kernel
  # table. A daemon rewriting its PID can briefly leave an empty locked file.
  _idle=
  if { flock -n 9 && [ "$(stat -Lc %s /proc/self/fd/9)" = 0 ]; } 9< "$_lock"; then
    _idle=" idle"
  fi
  ln "$_lock" "$MODPATH/state/sync.lock" &&
    stat -c "%d:%i$_idle" "$_live/bin/tosya-sync" > "$MODPATH/state/previous-sync"
}

_ping_rc=1
if [ -x "$MODPATH/bin/tosya-sync" ]; then
  _ping_rc=0
  "$MODPATH/bin/tosya-sync" ping >/dev/null 2>&1 || _ping_rc=$?
fi

_live=/data/adb/modules/tosya
if [ -f "$_live/ko/tosya.ko" ] || [ "$_ping_rc" -eq 0 ] || [ "$_ping_rc" -eq 3 ]; then
  # The manager can activate a staged directory without restarting the kernel.
  if ! cat /proc/sys/kernel/random/boot_id > "$MODPATH/state/boot-id" || [ ! -s "$MODPATH/state/boot-id" ]; then
    abort "! Cannot record kernel boot ID"
  fi
  if [ "$_mgr" = KernelSU ] && [ "$_ping_rc" -eq 0 ] && [ "$_fgetpriority_live" != true ] &&
     [ ! -e "$_live/state/previous-sync" ] && [ ! -e "$_live/state/previous-sync.pending" ] &&
     cmp -s "$MODPATH/ko/tosya.ko" "$_live/ko/tosya.ko" && prepare_sync_update; then
    MODULE_HOT_INSTALL_REQUEST=true
    MODULE_HOT_RUN_SCRIPT=start-sync.sh
    ui_print "- Kernel tosya.ko unchanged; requesting a hot update of the sync daemon."
  else
    MODULE_HOT_INSTALL_REQUEST=false
    echo unavailable > "$MODPATH/state/previous-sync.pending" || abort "! Cannot defer update"
    ui_print "! Kernel module changed or sync handoff unavailable. A full reboot is required."
  fi
elif [ "$_mgr" = KernelSU ] && [ "${KSU_HAS_HOT_INSTALL:-}" = true ] && [ "$_fgetpriority_live" != true ]; then
  MODULE_HOT_INSTALL_REQUEST=true
  MODULE_HOT_RUN_SCRIPT=first-install.sh
  ui_print "- Requesting a first hot install to load Tosya and start sync immediately."
else
  MODULE_HOT_INSTALL_REQUEST=false
  ui_print "- Reboot to load Tosya and start sync."
fi
