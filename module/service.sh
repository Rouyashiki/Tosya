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
  exit 1
fi
exec sh "$MODDIR/start-sync.sh" --boot
