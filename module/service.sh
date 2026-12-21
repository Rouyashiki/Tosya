#!/system/bin/sh
umask 022
MODDIR=${0%/*}
[ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ] || exit 0

# Fallback crash-guard cleanup for root managers without boot-completed.sh.
(
  i=0
  while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 90 ]; do
    sleep 1
    i=$((i + 1))
  done
  rm -f "$MODDIR/state/booting"
) >/dev/null 2>&1 &

if [ ! -s "$MODDIR/state/boot-id" ] || [ -e "$MODDIR/state/previous-sync.pending" ]; then
  echo "[sync] startup or handoff unconfirmed, full reboot required" >> "$MODDIR/state/sync.log"
  _cur_desc=""
  if [ -f "$MODDIR/module.prop" ] && [ ! -L "$MODDIR/module.prop" ]; then
    while IFS= read -r _line || [ -n "$_line" ]; do
      case "$_line" in
        description=*)
          _cur_desc="$_line"
          break
          ;;
      esac
    done < "$MODDIR/module.prop"
  fi
  case "$_cur_desc" in
    *❌* | *⚠️*) ;;
    *)
      [ -f "$MODDIR/cleanup.sh" ] &&
        sh "$MODDIR/cleanup.sh" --set-description \
          "kernel❌ sync❌ | 启动或交接未完成，请完整重启设备 / startup unconfirmed, full reboot required" \
          >/dev/null 2>&1 || true
      ;;
  esac
  exit 1
fi
exec sh "$MODDIR/start-sync.sh" --boot
