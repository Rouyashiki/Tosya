#!/system/bin/sh
# Start the sync daemon after loading Tosya or applying a userspace hot update.
umask 022
MODDIR=${0%/*}

read_sync_pid() {
  read -r _pid _seq _protocol < "$_lock" || return 1
  case "$_pid" in
    "" | *[!0-9]*) return 1 ;;
  esac
  [ "$_pid" -gt 1 ]
}

defer_update() {
  echo "[sync] $1 during hot update, full reboot required" >> "$MODDIR/state/sync.log"
}

retire_previous_sync() {
  _marker="$MODDIR/state/previous-sync"
  _lock="$MODDIR/state/sync.lock"
  [ -f "$_marker" ] || return 0
  if ! read -r _exe _state < "$_marker" || [ -z "$_exe" ]; then
    defer_update "cannot read previous daemon identity"
    return 1
  fi

  # --once can hold the lock for its entire run without publishing a PID.
  # This probe releases the lock before exec. Leave the marker for the daemon
  # so it can retry if another --once gets there first.
  _attempts=0
  _signaled=
  while [ -f "$_marker" ] && [ -f "$_lock" ]; do
    if flock -n 9 9< "$_lock"; then
      return 0
    elif [ "$?" -ne 1 ]; then
      defer_update "cannot probe sync.lock"
      return 1
    fi
    # Allow a long --once, a PID rewrite or a graceful shutdown. A stale PID,
    # inaccessible /proc or an ignored TERM must not keep the callback alive.
    if [ "$_attempts" -ge 30 ]; then
      defer_update "timed out waiting for sync.lock"
      return 1
    fi
    _attempts=$((_attempts + 1))
    if read_sync_pid; then
      for _fd in /proc/"$_pid"/fd/*; do
        [ "$_fd" -ef "$_lock" ] || continue
        if [ "/proc/$_pid/exe" -ef "$MODDIR/bin/tosya-sync" ]; then
          # Only the installed daemon can confirm that its PID was published.
          return 1
        fi
        [ "$_signaled" != "$_pid" ] || break
        if [ "$(stat -Lc '%d:%i' "/proc/$_pid/exe" 2>/dev/null)" != "$_exe" ]; then
          defer_update "cannot verify previous daemon"
          return 1
        fi
        if [ "$_protocol" != apks-v1 ]; then
          defer_update "previous daemon cannot transfer APK records"
          return 1
        fi
        # A daemon may have started after the installer saw an idle lock.
        if [ "$_state" = idle ] && ! echo "$_exe" > "$_marker"; then
          defer_update "cannot record pending APK transfer"
          return 1
        fi
        if ! kill -TERM "$_pid" 2>/dev/null; then
          defer_update "cannot stop previous daemon"
          return 1
        fi
        _signaled=$_pid
        break
      done
    fi
    sleep 1
  done
  return 0
}

[ -f "$MODDIR/cleanup.sh" ] && sh "$MODDIR/cleanup.sh" --ensure-hook >/dev/null 2>&1 || true

if [ -x "$MODDIR/bin/viola" ] && [ -x "$MODDIR/bin/tosya-sync" ]; then
  (
    trap '' HUP
    # The boot stage has already discarded records from a different kernel.
    if [ "${1:-}" = --boot ]; then
      _mode=--boot
    else
      _mode=--wait-for-handoff
      retire_previous_sync || exit 0
    fi
    unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_CONFIG_FILE LD_DEBUG LD_DEBUG_OUTPUT
    exec /system/bin/env -i PATH=/system/bin:/system/xbin "$MODDIR/bin/viola" \
      exec-sync --module-dir "$MODDIR" -- \
      --quiet \
      "$_mode" \
      --state-dir "$MODDIR/state" \
      --log "$MODDIR/state/sync.log" \
      --status-prop "$MODDIR/module.prop"
  ) </dev/null >/dev/null 2>&1 &
fi
