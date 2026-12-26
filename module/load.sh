#!/system/bin/sh
# Viola-authenticated kernel-module loader used by post-fs-data.sh.
# tosya.ko unlinks itself from /proc/modules after init, so active state is
# verified through Viola and Generic Netlink v11.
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
  _viola="$_moddir/bin/viola"
  _guard="$_moddir/state/booting"
  _kmi=""
  _ko=""
  _rc=0
  _prc=0

  if [ ! -x "$_viola" ] || [ -L "$_viola" ]; then
    echo "[load] missing executable Viola verifier, full reboot required"
    tosya_set_desc "$_moddir" \
      "viola❌ sync❌ | 缺少 Viola 验签器，请重新刷入官方原版包 / missing Viola verifier"
    return 1
  fi

  unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_CONFIG_FILE LD_DEBUG LD_DEBUG_OUTPUT
  /system/bin/env -i PATH=/system/bin:/system/xbin "$_viola" ping --module-dir "$_moddir" >/dev/null 2>&1 || _prc=$?
  case "$_prc" in
    0)
      return 0
      ;;
    1) ;;
    3)
      echo "[load] active tosya.ko in RAM differs from this build or ABI, full reboot required"
      tosya_set_desc "$_moddir" \
        "kernel⚠️ sync❌ | 内核模块已更新，请完整重启设备 / kernel build mismatch, full reboot required"
      rm -f "$_guard"
      return 1
      ;;
    *)
      echo "[load] Viola verification failed, full reboot required"
      tosya_set_desc "$_moddir" \
        "viola❌ sync❌ | 模块文件或签名校验失败，请刷入官方原版包 / Viola verification failed"
      rm -f "$_guard"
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

  if [ -f "$_moddir/state/selected_kmi" ] && [ ! -L "$_moddir/state/selected_kmi" ]; then
    read -r _kmi < "$_moddir/state/selected_kmi" || _kmi=""
  fi
  _ko="$_moddir/ko/${_kmi}_arm64_tosya.ko"
  if [ -z "$_kmi" ] || [ ! -f "$_ko" ] || [ -L "$_ko" ]; then
    echo "[load] missing $_ko (unsupported KMI on $(uname -r)), full reboot required"
    tosya_set_desc "$_moddir" \
      "kernel❌ sync❌ | 缺少匹配的内核模块，请重新刷入并完整重启 / missing tosya.ko, full reboot required"
    rm -f "$_guard"
    return 1
  fi

  date '+%Y-%m-%d %H:%M:%S' > "$_guard" || return 1
  sync

  _rc=0
  /system/bin/env -i PATH=/system/bin:/system/xbin "$_viola" load --module-dir "$_moddir" || _rc=$?
  echo "[load] viola exit=$_rc at $(date '+%m-%d %H:%M:%S')"
  if [ "$_rc" -eq 0 ] &&
    /system/bin/env -i PATH=/system/bin:/system/xbin "$_viola" ping --module-dir "$_moddir" >/dev/null 2>&1; then
    return 0
  fi

  if [ "$_rc" -eq 3 ]; then
    echo "[load] active tosya.ko in RAM belongs to a different build, full reboot required"
    tosya_set_desc "$_moddir" \
      "kernel⚠️ sync❌ | 内核模块已更新，请完整重启设备 / kernel build mismatch, full reboot required"
    rm -f "$_guard"
    return 1
  fi

  if [ "$_rc" -eq 4 ]; then
    echo "[load] Viola verification failed, full reboot required"
    tosya_set_desc "$_moddir" \
      "viola❌ sync❌ | 模块文件或签名校验失败，请刷入官方原版包 / Viola verification failed"
    rm -f "$_guard"
    return 1
  fi

  if _conflict="$(tosya_detect_conflict)"; then
    echo "[load] conflict: $_conflict is incompatible with Tosya; refusing to load"
    tosya_set_desc "$_moddir" \
      "conflict❌ | 检测到冲突组件 fgetpriority，请禁用或卸载后完整重启 / conflicting fgetpriority detected, remove it and reboot"
    rm -f "$_guard"
    return 1
  fi

  echo "[load] kernel module load failed, full reboot required"
  tosya_set_desc "$_moddir" \
    "kernel❌ sync❌ | 内核模块加载失败，请查看日志并完整重启设备 / kernel load failed, full reboot required"
  rm -f "$_guard"
  return 1
}
