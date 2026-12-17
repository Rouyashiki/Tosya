#!/system/bin/sh
umask 022
MODDIR=${0%/*}
mkdir -p "$MODDIR/state"
. "$MODDIR/load.sh"

tosya_load "$MODDIR" manual >>"$MODDIR/state/sync.log" 2>&1
sh "$MODDIR/start-sync.sh" --boot

# Fallback crash-guard cleanup for root managers without boot-completed.sh.
(
  i=0
  while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 90 ]; do
    sleep 1
    i=$((i + 1))
  done
  rm -f "$MODDIR/state/booting"
) >/dev/null 2>&1 &
