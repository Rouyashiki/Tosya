#!/system/bin/sh
# shellcheck disable=SC2034
SKIPUNZIP=1

ui_print "- Tosya (kernel module + Viola + tosya-sync)"

_arch="$(uname -m)"
[ "$_arch" = "aarch64" ] || abort "! Unsupported architecture: $_arch (arm64 only)"

# Bootstrap the SHA-256 package verifier before extracting or executing any binary.
_verify_root="${TMPDIR:-/dev/tmp}"
mkdir -p "$_verify_root" || abort "! Cannot prepare temporary verification directory"
TOSYA_VERIFY_DIR="$(mktemp -d "$_verify_root/tosya-verify.XXXXXX")" ||
  abort "! Cannot create package verification directory"
abort_bootstrap() {
  rm -rf "$TOSYA_VERIFY_DIR"
  abort "$1"
}
unzip -o "$ZIPFILE" verify.sh verify.sh.sha256 -d "$TOSYA_VERIFY_DIR" >&2 ||
  abort_bootstrap "! Cannot extract verifier; please try downloading the ZIP again"
if [ ! -f "$TOSYA_VERIFY_DIR/verify.sh" ] || [ -L "$TOSYA_VERIFY_DIR/verify.sh" ] ||
  [ ! -f "$TOSYA_VERIFY_DIR/verify.sh.sha256" ] ||
  [ -L "$TOSYA_VERIFY_DIR/verify.sh.sha256" ]; then
  abort_bootstrap "! Missing verifier; please try downloading the ZIP again"
fi
TOSYA_VERIFY_HASH="$(cat "$TOSYA_VERIFY_DIR/verify.sh.sha256")"
[ "${#TOSYA_VERIFY_HASH}" -eq 64 ] ||
  abort_bootstrap "! Invalid verifier checksum; please try downloading the ZIP again"
case "$TOSYA_VERIFY_HASH" in
  *[!0-9a-f]*)
    abort_bootstrap "! Invalid verifier checksum; please try downloading the ZIP again"
    ;;
esac
(cd "$TOSYA_VERIFY_DIR" && printf '%s  verify.sh\n' "$TOSYA_VERIFY_HASH" | sha256sum -c - >/dev/null) ||
  abort_bootstrap "! Corrupted verifier; please try downloading the ZIP again"
# shellcheck source=/dev/null
. "$TOSYA_VERIFY_DIR/verify.sh"
tosya_verify_package

set_perm_recursive "$MODPATH" 0 0 0755 0644
[ -f "$MODPATH/bin/viola" ] && [ ! -L "$MODPATH/bin/viola" ] ||
  abort_bootstrap "! Missing Viola verifier"
chmod 0755 "$MODPATH/bin/viola" || abort_bootstrap "! Cannot execute Viola"
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_CONFIG_FILE LD_DEBUG LD_DEBUG_OUTPUT
_viola_verified=true
/system/bin/env -i PATH=/system/bin:/system/xbin "$MODPATH/bin/viola" verify \
  --module-dir "$MODPATH" --installer-dir "$TOSYA_VERIFY_DIR" ||
  _viola_verified=false
rm -rf "$TOSYA_VERIFY_DIR"
[ "$_viola_verified" = true ] ||
  abort "! Tosya core verification failed"

_adb_dir="${TOSYA_ADB_DIR:-/data/adb}"
_proc_modules="${TOSYA_PROC_MODULES:-/proc/modules}"
_proc_config="${TOSYA_PROC_CONFIG:-/proc/config.gz}"
_sys_module_dir="${TOSYA_SYS_MODULE_DIR:-/sys/module}"

_tosya_clean_locale() {
  _cl_cr="$(printf '\r')"
  _cl_val="${1%"$_cl_cr"}"
  case "$_cl_val" in
    "" | "null" | "NULL" | [!A-Za-z]* | *[!A-Za-z0-9_,@.-]*)
      ;;
    *)
      printf '%s' "$_cl_val"
      ;;
  esac
}

_sys_lang="$(_tosya_clean_locale "${SYSTEM_LANG:-}")"
if [ -z "$_sys_lang" ] && command -v getprop >/dev/null 2>&1; then
  _sys_lang="$(_tosya_clean_locale "$(getprop persist.sys.locale 2>/dev/null || true)")"
  if [ -z "$_sys_lang" ]; then
    _sys_lang="$(_tosya_clean_locale "$(getprop persist.sys.language 2>/dev/null || true)")"
  fi
fi
if [ -z "$_sys_lang" ] && [ "${BOOTMODE:-false}" = "true" ] && command -v settings >/dev/null 2>&1; then
  if command -v timeout >/dev/null 2>&1; then
    _raw_locales="$(timeout 2 settings get system system_locales 2>/dev/null || true)"
  else
    _raw_locales="$(settings get system system_locales 2>/dev/null || true)"
  fi
  _sys_lang="$(_tosya_clean_locale "$_raw_locales")"
fi
if [ -z "$_sys_lang" ] && command -v getprop >/dev/null 2>&1; then
  _sys_lang="$(_tosya_clean_locale "$(getprop ro.product.locale 2>/dev/null || true)")"
  if [ -z "$_sys_lang" ]; then
    _sys_lang="$(_tosya_clean_locale "$(getprop ro.product.locale.language 2>/dev/null || true)")"
  fi
fi
_is_zh=false
case "${_sys_lang%%,*}" in
  [zZ][hH] | [zZ][hH][_.@-]*)
    _is_zh=true
    ;;
esac

_tosya_msg() {
  if [ "$_is_zh" = true ]; then
    printf '%s' "$1"
  else
    printf '%s' "$2"
  fi
}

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
  abort "$(_tosya_msg \
    '! 冲突：当前内核内置了 CONFIG_FGETPRIORITY=y，与 Tosya 不兼容。' \
    '! Conflict: running kernel has CONFIG_FGETPRIORITY=y built in, which is incompatible with Tosya.')"
fi
if fgetpriority_module_enabled; then
  abort "$(_tosya_msg \
    '! 冲突：已启用 fgetpriority 模块，与 Tosya 不兼容。请先禁用或卸载 fgetpriority 并重启后再刷入 Tosya。' \
    '! Conflict: fgetpriority is enabled and incompatible with Tosya. Disable or remove fgetpriority and reboot before installing Tosya.')"
fi
_fgetpriority_live=false
if fgetpriority_loaded; then
  _fgetpriority_live=true
  ui_print "$(_tosya_msg \
    '! 冲突：当前运行内核中仍加载着 fgetpriority，需完整重启后 Tosya 才能加载。' \
    '! Conflict: fgetpriority is still loaded in the running kernel; a full reboot is required before Tosya can load.')"
fi

_apd=""
[ -x "$_adb_dir/apd" ] && _apd="$_adb_dir/apd"
[ -z "$_apd" ] && [ -x "$_adb_dir/ap/bin/apd" ] && _apd="$_adb_dir/ap/bin/apd"
_ksud=""
[ -x "$_adb_dir/ksud" ] && _ksud="$_adb_dir/ksud"
[ -z "$_ksud" ] && [ -x "$_adb_dir/ksu/bin/ksud" ] && _ksud="$_adb_dir/ksu/bin/ksud"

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
ui_print "$(_tosya_msg "- Root 管理器: $_mgr (加载器: viola)" "- Root manager: $_mgr (loader: viola)")"

_tosya_check_modules_dir_perm() {
  _modules_dir="$_adb_dir/modules"
  if [ -L "$_modules_dir" ]; then
    abort "$(_tosya_msg \
      "! $_modules_dir 不能是符号链接" \
      "! $_modules_dir must be a real directory, not a symlink")"
  fi
  [ -e "$_modules_dir" ] || return 0
  [ -d "$_modules_dir" ] || abort "$(_tosya_msg "! $_modules_dir 不是目录" "! $_modules_dir is not a directory")"
  if ! command -v stat >/dev/null 2>&1; then
    abort "$(_tosya_msg \
      "! 无法检查 $_modules_dir 权限（缺少 stat）" \
      "! Cannot inspect $_modules_dir permissions (stat unavailable)")"
  fi

  _check_root_uid=false
  if command -v id >/dev/null 2>&1 && command -v chown >/dev/null 2>&1 &&
    [ "$(id -u 2>/dev/null || echo 1)" = "0" ]; then
    _check_root_uid=true
  fi

  _cur_mode="$(stat -c '%a' "$_modules_dir" 2>/dev/null)" || _cur_mode=""
  case "$_cur_mode" in
    "" | *[!0-7]*)
      abort "$(_tosya_msg \
        "! 无法读取 $_modules_dir 权限" \
        "! Cannot inspect permissions of $_modules_dir")"
      ;;
  esac

  _bad_uid=false
  _cur_uid="0"
  if [ "$_check_root_uid" = true ]; then
    _cur_uid="$(stat -c '%u' "$_modules_dir" 2>/dev/null)" || _cur_uid=""
    case "$_cur_uid" in
      "" | *[!0-9]*)
        abort "$(_tosya_msg \
          "! 无法读取 $_modules_dir 属主" \
          "! Cannot inspect owner of $_modules_dir")"
        ;;
      0) ;;
      *) _bad_uid=true ;;
    esac
  fi

  case "$_cur_mode" in
    700 | 0700 | 755 | 0755)
      if [ "$_bad_uid" = false ]; then
        return 0
      fi
      ;;
  esac

  case "${#_cur_mode}" in
    1) _cur_label="000$_cur_mode" ;;
    2) _cur_label="00$_cur_mode" ;;
    3) _cur_label="0$_cur_mode" ;;
    *) _cur_label="$_cur_mode" ;;
  esac
  if [ "$_mgr" = "APatch" ]; then
    _target_mode="0700"
    _expect_mode="700"
  else
    _target_mode="0755"
    _expect_mode="755"
  fi
  if [ "$_bad_uid" = true ]; then
    _cur_state="uid=$_cur_uid, mode=$_cur_label"
    _target_state="0:0 $_target_mode"
    ui_print "$(_tosya_msg \
      "! 检测到 $_modules_dir 属主或权限异常: $_cur_state（应为 root 0700 或 0755）" \
      "! $_modules_dir owner or permissions are $_cur_state (expected root 0700 or 0755)")"
  else
    _cur_state="$_cur_label"
    _target_state="$_target_mode"
    ui_print "$(_tosya_msg \
      "! 检测到 $_modules_dir 权限异常: $_cur_state（应为 0700 或 0755）" \
      "! $_modules_dir permissions are $_cur_state (expected 0700 or 0755)")"
  fi
  if ! command -v getevent >/dev/null 2>&1 || ! command -v timeout >/dev/null 2>&1; then
    abort "$(_tosya_msg \
      '! 缺少 getevent 或 timeout，无法通过音量键交互修复权限' \
      '! Permission repair prompt requires getevent and timeout')"
  fi
  ui_print "$(_tosya_msg \
    "- 是否将 $_modules_dir 权限修复为 $_target_state？（120 秒超时）" \
    "- Repair $_modules_dir to $_target_state? (120s timeout)")"
  ui_print "$(_tosya_msg \
    "- 音量上：修复为 $_target_state 并继续刷入" \
    "- Volume Up: repair to $_target_state and continue")"
  ui_print "$(_tosya_msg \
    '- 音量下：取消刷入' \
    '- Volume Down: abort installation')"

  _deadline=0
  while :; do
    read -r _uptime _ < /proc/uptime || return 1
    _now=${_uptime%%.*}
    case "$_now" in
      "" | *[!0-9]*) return 1 ;;
    esac
    if [ "$_deadline" -eq 0 ]; then
      _deadline=$((_now + 120))
    fi
    [ "$_now" -lt "$_deadline" ] || return 1
    _event="$(timeout "$((_deadline - _now))" getevent -qlc 1 2>/dev/null)" || return 1
    case "$_event" in
      *KEY_VOLUMEUP*DOWN*)
        if [ -L "$_modules_dir" ] || [ ! -d "$_modules_dir" ]; then
          abort "$(_tosya_msg \
            "! $_modules_dir 状态已变化，拒绝修改权限" \
            "! $_modules_dir changed during prompt; refusing to chmod")"
        fi
        if [ "$_bad_uid" = true ] && ! chown -h 0:0 "$_modules_dir"; then
          abort "$(_tosya_msg \
            "! 修复 $_modules_dir 属主为 root:root 失败" \
            "! Failed to set root:root owner on $_modules_dir")"
        fi
        if ! chmod a-st "$_modules_dir" || ! chmod "$_target_mode" "$_modules_dir"; then
          abort "$(_tosya_msg \
            "! 修复 $_modules_dir 权限为 $_target_mode 失败" \
            "! Failed to set $_target_mode on $_modules_dir")"
        fi
        if [ -L "$_modules_dir" ] || [ ! -d "$_modules_dir" ]; then
          abort "$(_tosya_msg \
            "! $_modules_dir 不是有效目录" \
            "! $_modules_dir is not a valid directory")"
        fi
        _new_mode="$(stat -c '%a' "$_modules_dir" 2>/dev/null)" || _new_mode=""
        if [ "$_new_mode" != "$_expect_mode" ] && [ "$_new_mode" != "$_target_mode" ]; then
          abort "$(_tosya_msg \
            "! 校验 $_modules_dir 权限 $_target_mode 失败（当前 ${_new_mode:-unknown}）" \
            "! Failed to verify $_target_mode on $_modules_dir (got ${_new_mode:-unknown})")"
        fi
        if [ "$_check_root_uid" = true ] &&
          [ "$(stat -c '%u' "$_modules_dir" 2>/dev/null || true)" != "0" ]; then
          abort "$(_tosya_msg \
            "! 校验 $_modules_dir root 属主失败" \
            "! Failed to verify root owner on $_modules_dir")"
        fi
        ui_print "$(_tosya_msg \
          "- 已将 $_modules_dir 权限从 $_cur_state 修复为 $_target_state" \
          "- Repaired $_modules_dir permissions: $_cur_state -> $_target_state")"
        return 0
        ;;
      *KEY_VOLUMEDOWN*DOWN*)
        abort "$(_tosya_msg \
          "! 已取消刷入：$_modules_dir 权限保持 $_cur_state" \
          "! Installation aborted: $_modules_dir permissions left at $_cur_state")"
        ;;
      "")
        return 1
        ;;
    esac
  done
}

_tosya_check_modules_dir_perm ||
  abort "$(_tosya_msg \
    '! 音量键输入失败或超过 120 秒未响应，已取消刷入' \
    '! Volume-key input failed or timed out after 120 seconds')"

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
  [ "$#" -gt 0 ] || abort "$(_tosya_msg '! 安装包中未找到内核模块' '! No kernel modules in this package')"
  if ! command -v getevent >/dev/null 2>&1 || ! command -v timeout >/dev/null 2>&1; then
    abort "$(_tosya_msg '! 手动选择 KMI 需要 getevent 和 timeout' '! KMI selection requires getevent and timeout')"
  fi

  ui_print "$(_tosya_msg '- 请选择内核 KMI（120 秒超时）' '- Select your kernel KMI (120s timeout)')"
  ui_print "$(_tosya_msg '- 音量上：切换下一个（循环），音量下：确认选择' '- Volume Up: next (wraps), Volume Down: confirm')"
  _deadline=0
  while :; do
    read -r _uptime _ < /proc/uptime || return 1
    _now=${_uptime%%.*}
    case "$_now" in
      "" | *[!0-9]*) return 1 ;;
    esac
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
  ui_print "$(_tosya_msg \
    "! 未能为 ${_release:-未知内核} 自动匹配唯一 KMI（解析结果: ${KMI:-unknown}）" \
    "! No unique KMI match for ${_release:-unknown kernel} (parsed: ${KMI:-unknown})")"
  select_kmi || abort "$(_tosya_msg \
    '! 音量键输入失败或超过 120 秒未响应，已取消刷入' \
    '! Volume-key input failed or timed out after 120 seconds')"
fi

_keep_ko="$MODPATH/ko/${KMI}_arm64_tosya.ko"
[ -f "$_keep_ko" ] && [ ! -L "$_keep_ko" ] ||
  abort "! Missing kernel module for $KMI"
mkdir -p "$MODPATH/state" || abort "! Cannot create module state directory"
printf '%s\n' "$KMI" > "$MODPATH/state/selected_kmi" ||
  abort "! Cannot save selected KMI"
printf '%s\n' "$_release" > "$MODPATH/state/selected_release" ||
  abort "! Cannot save selected kernel release"
for _candidate in "$MODPATH"/ko/*_arm64_tosya.ko; do
  [ "$_candidate" = "$_keep_ko" ] && continue
  rm -f "$_candidate" || abort "! Cannot remove unused kernel modules"
done
ui_print "$(_tosya_msg \
  "- 已为 ${_release:-未知内核} 选择 ${KMI}_arm64_tosya.ko" \
  "- Selected ${KMI}_arm64_tosya.ko for ${_release:-unknown kernel}")"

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
chmod 0644 "$_keep_ko"

if [ -d "$_adb_dir/modules/hma-uidfake" ] && [ ! -f "$_adb_dir/modules/hma-uidfake/disable" ]; then
  ui_print "$(_tosya_msg \
    '! 提示：旧版 hma-uidfake 仍处于启用状态，请在重启前将其禁用。' \
    '! Note: legacy hma-uidfake is still enabled; disable it before rebooting.')"
fi

# KernelSU can still fall back to a reboot after customize.sh returns. Keep
# the live daemon running and preserve its flock across the directory swap.
prepare_sync_update() {
  _lock="$_live/state/sync.lock"
  [ "${KSU_HAS_HOT_INSTALL:-}" = true ] || return 1
  flock -n 9 9< "$MODPATH/bin/tosya-sync" 2>/dev/null || return 1
  [ ! -L "$_lock" ] || return 1
  if [ ! -e "$_lock" ]; then
    (umask 077; : >> "$_lock") || return 1
  fi
  if [ -f "$_lock" ] && read -r _pid _seq _protocol < "$_lock"; then
    case "$_pid" in
      "" | *[!0-9]*) ;;
      *) [ "$_protocol" = apks-v1 ] || return 1 ;;
    esac
  fi
  [ -f "$_lock" ] || return 1
  _idle=
  if { flock -n 9 && [ "$(stat -Lc %s /proc/self/fd/9)" = 0 ]; } 9< "$_lock"; then
    _idle=" idle"
  fi
  ln "$_lock" "$MODPATH/state/sync.lock" &&
    stat -c "%d:%i$_idle" "$_live/bin/tosya-sync" > "$MODPATH/state/previous-sync"
}

_ping_rc=1
if [ -x "$MODPATH/bin/viola" ]; then
  _ping_rc=0
  /system/bin/env -i PATH=/system/bin:/system/xbin "$MODPATH/bin/viola" ping --module-dir "$MODPATH" >/dev/null 2>&1 ||
    _ping_rc=$?
  [ "$_ping_rc" -ne 4 ] || abort "! Post-staging Viola verification failed"
fi

_live=/data/adb/modules/tosya
_live_has_ko=false
for _existing_ko in "$_live"/ko/*.ko; do
  if [ -f "$_existing_ko" ]; then
    _live_has_ko=true
    break
  fi
done
if [ "$_live_has_ko" = true ] || [ "$_ping_rc" -eq 0 ] || [ "$_ping_rc" -eq 3 ]; then
  if ! cat /proc/sys/kernel/random/boot_id > "$MODPATH/state/boot-id" || [ ! -s "$MODPATH/state/boot-id" ]; then
    abort "! Cannot record kernel boot ID"
  fi
  if [ "$_mgr" = KernelSU ] && [ "$_ping_rc" -eq 0 ] && [ "$_fgetpriority_live" != true ] &&
    [ ! -e "$_live/state/previous-sync" ] && [ ! -e "$_live/state/previous-sync.pending" ] &&
    [ -f "$_live/ko/${KMI}_arm64_tosya.ko" ] &&
    cmp -s "$_keep_ko" "$_live/ko/${KMI}_arm64_tosya.ko" && prepare_sync_update; then
    MODULE_HOT_INSTALL_REQUEST=true
    MODULE_HOT_RUN_SCRIPT=start-sync.sh
    ui_print "$(_tosya_msg \
      '- 内核模块 tosya.ko 未变化，正在请求热更新同步守护进程。' \
      '- Kernel tosya.ko unchanged; requesting a hot update of the sync daemon.')"
  else
    MODULE_HOT_INSTALL_REQUEST=false
    echo unavailable > "$MODPATH/state/previous-sync.pending" || abort "! Cannot defer update"
    ui_print "$(_tosya_msg \
      '! 内核模块已变更或同步交接不可用，请完整重启设备。' \
      '! Kernel module changed or sync handoff unavailable. A full reboot is required.')"
  fi
elif [ "$_mgr" = KernelSU ] && [ "${KSU_HAS_HOT_INSTALL:-}" = true ] && [ "$_fgetpriority_live" != true ]; then
  MODULE_HOT_INSTALL_REQUEST=true
  MODULE_HOT_RUN_SCRIPT=first-install.sh
  ui_print "$(_tosya_msg \
    '- 正在请求首次热安装，立即加载 Tosya 并启动同步守护进程。' \
    '- Requesting a first hot install to load Tosya and start sync immediately.')"
else
  MODULE_HOT_INSTALL_REQUEST=false
  ui_print "$(_tosya_msg \
    '- 请重启设备以加载 Tosya 并启动同步服务。' \
    '- Reboot to load Tosya and start sync.')"
fi
