#!/system/bin/sh
# Tosya module description management and disabled-state cleanup hook.

ADB_DIR="${TOSYA_ADB_DIR:-/data/adb}"
MODULE_DIR="${TOSYA_MODULE_DIR:-$ADB_DIR/modules/tosya}"
UPDATE_DIR="${TOSYA_UPDATE_DIR:-$ADB_DIR/modules_update/tosya}"
HOOK_DIR="$ADB_DIR/service.d"
HOOK="$HOOK_DIR/.tosyacleanup.sh"

case "$0" in
  */*) _src_dir="${0%/*}" ;;
  *) _src_dir="." ;;
esac
[ -n "$_src_dir" ] || _src_dir="/"

prop_field() {
  _pf_file="$1"
  _pf_key="$2"
  _pf_cr="$(printf '\r')"
  _pf_line=""
  while IFS= read -r _pf_line || [ -n "$_pf_line" ]; do
    _pf_line="${_pf_line%"$_pf_cr"}"
    case "$_pf_line" in
      "${_pf_key}="*)
        printf '%s' "${_pf_line#"${_pf_key}="}"
        return 0
        ;;
    esac
  done < "$_pf_file"
  return 1
}

count_prop_key() {
  _cpk_count="$(grep -c "^${2}=" "$1" 2>/dev/null || true)"
  printf '%s' "${_cpk_count:-0}"
}

valid_prop() {
  [ -f "$1" ] && [ ! -L "$1" ] &&
    [ "$(count_prop_key "$1" id)" = "1" ] &&
    [ "$(prop_field "$1" id)" = "tosya" ] &&
    [ "$(count_prop_key "$1" version)" = "1" ] &&
    [ "$(count_prop_key "$1" versionCode)" = "1" ] &&
    [ "$(count_prop_key "$1" description)" = "1" ]
}

make_temp_file() {
  _mtf_dir="$1"
  _mtf_prefix="$2"
  _mtf_n=0
  while [ "$_mtf_n" -lt 32 ]; do
    _mtf_candidate="$_mtf_dir/${_mtf_prefix}.$$.$_mtf_n"
    if (umask 077; set -C; : > "$_mtf_candidate") 2>/dev/null; then
      printf '%s' "$_mtf_candidate"
      return 0
    fi
    _mtf_n=$((_mtf_n + 1))
  done
  return 1
}

read_single_line() {
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  _rsl_val=""
  read -r _rsl_val < "$1" || [ -n "$_rsl_val" ] || return 1
  [ -n "$_rsl_val" ] || return 1
  printf '%s' "$_rsl_val"
}

module_inactive() {
  [ -e "$1/disable" ] || [ -L "$1/disable" ] ||
    [ -e "$1/remove" ] || [ -L "$1/remove" ]
}

write_description() {
  _wd_dir="$1"
  _wd_desc="$2"
  _wd_allow="${3:-0}"
  _wd_nl='
'
  _wd_cr="$(printf '\r')"
  [ -n "$_wd_desc" ] || return 1
  case "$_wd_desc" in
    *"$_wd_nl"* | *"$_wd_cr"*) return 1 ;;
  esac
  [ -d "$_wd_dir" ] && [ ! -L "$_wd_dir" ] || return 1
  if [ "$_wd_allow" != "1" ] && module_inactive "$_wd_dir"; then
    return 0
  fi
  _wd_prop="$_wd_dir/module.prop"
  valid_prop "$_wd_prop" || return 1
  _wd_tmp="$(make_temp_file "$_wd_dir" ".module.prop.tmp")" || return 1
  if ! {
    _wd_line=""
    while IFS= read -r _wd_line || [ -n "$_wd_line" ]; do
      _wd_line="${_wd_line%"$_wd_cr"}"
      case "$_wd_line" in
        description=*) printf 'description=%s\n' "$_wd_desc" ;;
        *) printf '%s\n' "$_wd_line" ;;
      esac
    done < "$_wd_prop"
  } > "$_wd_tmp"; then
    rm -f "$_wd_tmp"
    return 1
  fi
  if ! chmod 0644 "$_wd_tmp"; then
    rm -f "$_wd_tmp"
    return 1
  fi
  if [ "$_wd_allow" != "1" ] && module_inactive "$_wd_dir"; then
    rm -f "$_wd_tmp"
    return 0
  fi
  if ! mv -f "$_wd_tmp" "$_wd_prop"; then
    rm -f "$_wd_tmp"
    return 1
  fi
  return 0
}

install_hook() {
  _ih_src="$1"
  valid_prop "$_ih_src/module.prop.orig" || return 1
  [ -f "$0" ] && [ ! -L "$0" ] || return 1
  mkdir -p "$HOOK_DIR" || return 1
  [ -d "$ADB_DIR" ] && [ ! -L "$ADB_DIR" ] || return 1
  [ -d "$HOOK_DIR" ] && [ ! -L "$HOOK_DIR" ] || return 1
  [ ! -L "$HOOK" ] || return 1
  # Stage outside service.d so concurrent common-script scans never see a temp entry.
  _ih_tmp="$(make_temp_file "$ADB_DIR" ".tosyacleanup.tmp")" || return 1
  if ! cat "$0" > "$_ih_tmp" || ! chmod 0700 "$_ih_tmp" ||
    ! mv -f "$_ih_tmp" "$HOOK"; then
    rm -f "$_ih_tmp"
    return 1
  fi
  return 0
}

case "${1:-}" in
  --install-hook)
    [ "$#" -eq 1 ] || exit 2
    install_hook "$_src_dir"
    exit $?
    ;;
  --ensure-hook)
    [ "$#" -eq 1 ] || exit 2
    if [ ! -f "$HOOK" ] || [ -L "$HOOK" ]; then
      if [ -f "$_src_dir/module.prop.orig" ]; then
        install_hook "$_src_dir"
        exit $?
      fi
    fi
    exit 0
    ;;
  --set-description)
    [ "$#" -ge 2 ] && [ "$#" -le 3 ] || exit 2
    _allow=0
    if [ "$#" -eq 3 ]; then
      [ "$3" = "--allow-disabled" ] || exit 2
      _allow=1
    fi
    write_description "$_src_dir" "$2" "$_allow"
    exit $?
    ;;
  "")
    [ "$#" -eq 0 ] || exit 2
    ;;
  *)
    exit 2
    ;;
esac

# Wait for a pending replacement before acting on the old module directory.
if [ -d "$UPDATE_DIR" ] && [ ! -L "$UPDATE_DIR" ]; then
  exit 0
fi
if [ ! -d "$MODULE_DIR" ] || [ -L "$MODULE_DIR" ] ||
  [ -e "$MODULE_DIR/remove" ] || [ -L "$MODULE_DIR/remove" ]; then
  rm -f "$HOOK"
  exit 0
fi
[ -e "$MODULE_DIR/disable" ] || [ -L "$MODULE_DIR/disable" ] || exit 0

_current_boot="$(read_single_line /proc/sys/kernel/random/boot_id || true)"
_auto_boot="$(read_single_line "$MODULE_DIR/state/auto-disabled" || true)"
if [ -n "$_current_boot" ] && [ "$_auto_boot" = "$_current_boot" ]; then
  # Keep the crash-guard auto-disable alert visible during the current boot.
  exit 0
fi

_last_boot="$(read_single_line "$MODULE_DIR/state/boot-id" || true)"
if [ -n "$_current_boot" ] && [ "$_last_boot" = "$_current_boot" ]; then
  # Disabled followed by a soft reboot leaves tosya.ko resident in memory.
  write_description "$MODULE_DIR" \
    "disabled⏸️ | 内核模块仍在运行，请完整重启以彻底卸载 / full reboot required to unload kernel module" 1
  exit 0
fi

_original="$MODULE_DIR/module.prop.orig"
_current="$MODULE_DIR/module.prop"
valid_prop "$_original" || exit 1
if [ -f "$_current" ] && [ ! -L "$_current" ] && [ ! -s "$_current" ]; then
  : # Recover a zero-byte module.prop left by an interrupted write.
else
  valid_prop "$_current" || exit 1
  _orig_ver="$(prop_field "$_original" version)"
  _orig_code="$(prop_field "$_original" versionCode)"
  [ -n "$_orig_ver" ] && [ -n "$_orig_code" ] &&
    [ "$_orig_ver" = "$(prop_field "$_current" version)" ] &&
    [ "$_orig_code" = "$(prop_field "$_current" versionCode)" ] || exit 1
fi

_restore_tmp="$(make_temp_file "$MODULE_DIR" ".module.prop.restore")" || exit 1
if ! cat "$_original" > "$_restore_tmp" || ! chmod 0644 "$_restore_tmp"; then
  rm -f "$_restore_tmp"
  exit 1
fi
if [ -e "$MODULE_DIR/remove" ] || [ -L "$MODULE_DIR/remove" ] ||
  { [ ! -e "$MODULE_DIR/disable" ] && [ ! -L "$MODULE_DIR/disable" ]; }; then
  rm -f "$_restore_tmp"
  exit 0
fi
if ! mv -f "$_restore_tmp" "$_current"; then
  rm -f "$_restore_tmp"
  exit 1
fi
rm -f "$MODULE_DIR/state/auto-disabled"
rm -f "$HOOK"
