#!/system/bin/sh
umask 022
MODDIR=${0%/*}
LOG="$MODDIR/state/sync.log"
CTL="$MODDIR/bin/tosya-sync"

echo "========================================"
echo " Tosya Status & HMA Sync"
echo " Kernel: $(uname -r)"
[ -f "$MODDIR/state/selected_kmi" ] && echo " Selected KMI: $(cat "$MODDIR/state/selected_kmi")"
echo "========================================"

daemon_alive() {
  [ -f "$MODDIR/state/sync.lock" ] || return 1
  read -r _pid _ _proto < "$MODDIR/state/sync.lock" 2>/dev/null || return 1
  case "$_pid" in ''|*[!0-9]*) return 1 ;; esac
  [ "$_pid" -gt 1 ] && [ "$_proto" = apks-v1 ] &&
    grep -q '^daemon-v1 ' "$MODDIR/state/sync.lock" 2>/dev/null &&
    [ "/proc/$_pid/exe" -ef "$CTL" ]
}

echo ""
echo "--- Running immediate HMA sync ---"
rc=1
if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
  echo "[sync] module disabled or pending removal, full reboot required"
elif [ -e "$MODDIR/state/previous-sync.pending" ]; then
  echo "[sync] startup or handoff unconfirmed, full reboot required if it persists"
elif [ -e "$MODDIR/state/previous-sync" ]; then
  echo "[sync] handoff in progress, full reboot required if it does not finish"
elif "$CTL" ping >/dev/null 2>&1; then
  if [ -s "$MODDIR/state/boot-id" ] && [ -f "$MODDIR/start-sync.sh" ] && ! daemon_alive; then
    sh "$MODDIR/start-sync.sh" --boot
    _i=0
    _max=20
    while [ "$_i" -lt "$_max" ]; do
      daemon_alive && break
      if sleep 0.1 2>/dev/null; then
        _i=$((_i + 1))
      else
        sleep 1
        _max=2
        _i=$((_i + 1))
      fi
    done
  fi
  "$CTL" --once --state-dir "$MODDIR/state" --log "$LOG" --status-prop "$MODDIR/module.prop"
  rc=$?
else
  echo "[sync] kernel module unavailable, full reboot required"
fi

echo ""
echo "--- Kernel Status ---"
"$CTL" status || rc=1

if [ -f "$LOG" ]; then
  echo ""
  echo "--- Recent sync.log ---"
  tail -n 15 "$LOG"
fi
exit $rc
