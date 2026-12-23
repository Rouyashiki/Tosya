#!/system/bin/sh
# Guarded kernel-module loader used by post-fs-data.sh.
# Supports KernelSU (ksud insmod), APatch (apd insmod), and fallback insmod.
# tosya.ko unlinks itself from /proc/modules after init, so active state is
# probed via Generic Netlink v11 ('tosya-sync ping') rather than lsmod.
tosya_set_desc() {
  _dir="$1"
  _msg="$2"
  _extra="${3:-}"
  [ -f "$_dir/cleanup.sh" ] || return 0
  if [ -n "$_extra" ]; then
    sh "$_dir/cleanup.sh" --set-description "$_msg" "$_extra" >/dev/null 2>&1 || true
  else
    sh "$_dir/cleanup.sh" --set-description "$_msg" >/dev/null 2>&1 || true
  fi
}

tosya_detect_conflict() {
  _proc_modules="${TOSYA_PROC_MODULES:-/proc/modules}"
  _proc_config="${TOSYA_PROC_CONFIG:-/proc/config.gz}"
  _sys_module_dir="${TOSYA_SYS_MODULE_DIR:-/sys/module}"
  if { [ -r "$_proc_modules" ] && grep -Eq '^fgetpriority[[:space:]]' "$_proc_modules" 2>/dev/null; } ||
    [ -d "$_sys_module_dir/fgetpriority" ]; then
    echo "fgetpriority (loaded module)"
    return 0
  fi
  if [ -r "$_proc_config" ]; then
    if command -v gzip >/dev/null 2>&1; then
      if gzip -dc "$_proc_config" 2>/dev/null | grep -qx 'CONFIG_FGETPRIORITY=y'; then
        echo "CONFIG_FGETPRIORITY=y (built-in kernel config)"
        return 0
      fi
    elif command -v zcat >/dev/null 2>&1; then
      if zcat "$_proc_config" 2>/dev/null | grep -qx 'CONFIG_FGETPRIORITY=y'; then
        echo "CONFIG_FGETPRIORITY=y (built-in kernel config)"
        return 0
      fi
    fi
  fi
  return 1
}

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
      tosya_set_desc "$_moddir" \
        "kernel⚠️ sync❌ | 内核模块已更新，请完整重启设备 / ABI mismatch, full reboot required"
      rm -f "$_guard"
      return 1
      ;;
    *)
      echo "[load] cannot run tosya-sync ping, full reboot required"
      tosya_set_desc "$_moddir" \
        "kernel❌ sync❌ | 同步组件无法运行，请重新刷入并完整重启 / cannot run tosya-sync, full reboot required"
      return 1
      ;;
  esac

  if [ -f "$_guard" ]; then
    echo "[load] previous boot did not reach boot_completed; auto-disabling module"
    rm -f "$_guard"
    if read -r _auto_boot < /proc/sys/kernel/random/boot_id && [ -n "$_auto_boot" ]; then
      mkdir -p "$_moddir/state" && printf '%s\n' "$_auto_boot" > "$_moddir/state/auto-disabled" || true
    fi
    touch "$_moddir/disable"
    tosya_set_desc "$_moddir" \
      "startup❌ | 上次启动未完成已自动禁用，排查后再重新启用 / auto-disabled after incomplete boot" \
      --allow-disabled
    return 1
  fi
  if _conflict="$(tosya_detect_conflict)"; then
    echo "[load] conflict: $_conflict is incompatible with Tosya; refusing to load"
    tosya_set_desc "$_moddir" \
      "conflict❌ | 检测到冲突组件 fgetpriority，请禁用或卸载后完整重启 / conflicting fgetpriority detected, remove it and reboot"
    rm -f "$_guard"
    return 1
  fi

  date '+%Y-%m-%d %H:%M:%S' > "$_guard" || return 1
  sync

  if [ ! -f "$_ko" ]; then
    echo "[load] missing $_ko (unsupported KMI on $(uname -r)), full reboot required"
    tosya_set_desc "$_moddir" \
      "kernel❌ sync❌ | 缺少匹配的内核模块，请重新刷入并完整重启 / missing tosya.ko, full reboot required"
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
      tosya_set_desc "$_moddir" \
        "kernel❌ sync❌ | 当前 APatch 不支持加载内核模块，请升级 APatch / upgrade APatch for insmod support"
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

  if _conflict="$(tosya_detect_conflict)"; then
    echo "[load] conflict: $_conflict is incompatible with Tosya; refusing to load"
    tosya_set_desc "$_moddir" \
      "conflict❌ | 检测到冲突组件 fgetpriority，请禁用或卸载后完整重启 / conflicting fgetpriority detected, remove it and reboot"
    rm -f "$_guard"
    return 1
  fi

  echo "[load] tosya netlink v11 did not come up, full reboot required"
  tosya_set_desc "$_moddir" \
    "kernel❌ sync❌ | 内核模块加载失败，请查看 Action 日志或完整重启 / kernel module load failed"
  rm -f "$_guard"
  return 1
}
