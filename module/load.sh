#!/system/bin/sh
# Guarded kernel-module loader used by post-fs-data.sh.
# Supports KernelSU (ksud insmod), APatch (apd insmod), and fallback insmod.
# tosya.ko unlinks itself from /proc/modules after init, so active state is
# probed via Generic Netlink v11 ('tosya-sync ping') rather than lsmod.
tosya_load() {
  _moddir="$1"
  _ko="$_moddir/ko/tosya.ko"
  _ctl="$_moddir/bin/tosya-sync"
  _guard="$_moddir/state/booting"
  _apd=""
  _ksud=""
  _loader=""
  _rc=1
  _prc=0
  "$_ctl" ping >/dev/null 2>&1 || _prc=$?
  case "$_prc" in
    0) return 0 ;;
    1) ;; # No compatible module responded.
    3)
      echo "[load] active tosya.ko in RAM has mismatched netlink ABI, full reboot required"
      rm -f "$_guard"
      return 1
      ;;
    *)
      echo "[load] cannot run tosya-sync ping, full reboot required"
      return 1
      ;;
  esac

  if [ -f "$_guard" ]; then
    echo "[load] previous boot did not reach boot_completed; auto-disabling module"
    rm -f "$_guard"
    touch "$_moddir/disable"
    return 1
  fi
  date '+%Y-%m-%d %H:%M:%S' > "$_guard" || return 1
  sync

  if [ ! -f "$_ko" ]; then
    echo "[load] missing $_ko (unsupported KMI on $(uname -r)), full reboot required"
    rm -f "$_guard"
    return 1
  fi

  if [ -x /data/adb/apd ]; then
    _apd="/data/adb/apd"
  elif [ -x /data/adb/ap/bin/apd ]; then
    _apd="/data/adb/ap/bin/apd"
  fi
  if [ -x /data/adb/ksud ]; then
    _ksud="/data/adb/ksud"
  elif [ -x /data/adb/ksu/bin/ksud ]; then
    _ksud="/data/adb/ksu/bin/ksud"
  fi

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
      _loader="apd"
      "$_apd" insmod "$_ko"
      _rc=$?
    else
      echo "[load] APatch apd lacks 'insmod'; upgrade APatch"
      rm -f "$_guard"
      return 1
    fi
  elif [ "$_mgr" = "KernelSU" ] && [ -n "$_ksud" ]; then
    _loader="ksud"
    "$_ksud" insmod "$_ko"
    _rc=$?
  else
    _loader="insmod"
    insmod "$_ko"
    _rc=$?
  fi

  echo "[load] $_loader exit=$_rc at $(date '+%m-%d %H:%M:%S')"
  if "$_ctl" ping >/dev/null 2>&1; then
    return 0
  fi

  echo "[load] tosya netlink v11 did not come up, full reboot required"
  rm -f "$_guard"
  return 1
}
