#!/system/bin/sh
cd "${0%/*}" || exit 1
[ ! -f disable ] && [ ! -f remove ] || exit 0
cd state || exit 1
# An installation awaiting its first load has no daemon to hand over.
[ -e boot-id ] || exit 0

fail_handoff() {
  echo "[sync] $1, full reboot required" >> sync.log
  exit 1
}

daemon_identity_matches() {
  {
    read -r saved_pid _ saved_protocol &&
      IFS= read -r manual_result &&
      read -r identity saved_boot saved_start extra
  } < sync.lock || return 1
  [ "$saved_pid" = "$pid" ] && [ "$saved_protocol" = apks-v1 ] &&
    [ "$identity" = daemon-v1 ] && [ -z "$extra" ] || return 1
  read -r current_boot < /proc/sys/kernel/random/boot_id || return 1
  [ "$saved_boot" = "$current_boot" ] || return 1
  case "$saved_start" in ''|*[!0-9]*) return 1 ;; esac
  process_stat=$(cat "/proc/$pid/stat") || return 1
  # comm can contain spaces and ')'. The remaining fields begin at field 3.
  process_fields=${process_stat##*) }
  [ "$process_fields" != "$process_stat" ] || return 1
  set -- $process_fields
  [ "$#" -ge 20 ] || return 1
  shift 19
  [ "$1" = "$saved_start" ]
}

# The daemon sees the request before TERM and writes its snapshot under flock.
# Keep the request in place on any failure. Only boot can reopen synchronization.
(set -C; echo restore > previous-sync.pending) || fail_handoff "handoff already pending"
[ ! -e previous-sync ] || fail_handoff "another handoff is pending"
read -r pid _ protocol < sync.lock || fail_handoff "cannot read daemon identity"
case "$pid" in ''|*[!0-9]*) fail_handoff "invalid daemon PID" ;; esac
if [ "$pid" -le 1 ] || [ "$protocol" != apks-v1 ] || [ ! "/proc/$pid/exe" -ef ../bin/tosya-sync ]; then
  fail_handoff "cannot verify daemon"
fi
for fd in /proc/"$pid"/fd/*; do
  [ "$fd" -ef sync.lock ] && break
done
[ "$fd" -ef sync.lock ] || fail_handoff "daemon does not own sync.lock"
if ! command -v timeout >/dev/null || ! command -v flock >/dev/null; then
  fail_handoff "cannot wait for sync.lock"
fi
daemon_identity_matches || fail_handoff "stale or unconfirmed daemon identity"
kill -TERM "$pid" || fail_handoff "cannot request daemon shutdown"

# Publish only after this owner releases the lock. Noclobber preserves any
# decision post-fs-data already made while waiting for the callback.
{
  timeout 15 flock -x 9 &&
    IFS= read -r header < sync.lock && [ "$header" = apks-v1 ] &&
    (set -C; echo soft-reboot > previous-sync)
} 9<sync.lock || fail_handoff "daemon exit or APK snapshot unconfirmed"
