#!/usr/bin/env bash
# Exercise installer staging, KernelSU's directory swap and the hot callback on Linux.
# Set TOSYA_SYNC_BIN to reuse a native host build of tosya-sync.
set -eu
cd "$(dirname "$0")/.."
root=$(mktemp -d)
live=$root/live
staged=$root/staged
export KSU=true
export STARTED=$root/started
pid=
stop_daemon() {
  local daemon
  if [ -s "$STARTED" ] && read -r daemon < "$STARTED" &&
     [ "/proc/$daemon/exe" -ef "$TOSYA_SYNC_BIN" ]; then
    kill -TERM "$daemon" 2>/dev/null || true
    flock -w 5 "$live/state/sync.lock" true
  fi
  rm -f "$STARTED"
}

cleanup() {
  stop_daemon || true
  if [ -n "$pid" ]; then
    kill -CONT "$pid" 2>/dev/null || true
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$root"
}
trap cleanup EXIT

if [ -z "${TOSYA_SYNC_BIN:-}" ]; then
  cmake -S src/tools -B "$root/tools" -DTOSYA_ENABLE_CLANG_TIDY=OFF
  cmake --build "$root/tools" --target tosya-sync syncer_test --parallel 4
  TOSYA_SYNC_BIN=$root/tools/tosya-sync
  # Watcher blocks TERM for signalfd, even if a later lock wait gets stuck.
  timeout -k 2 15 "$root/tools/syncer_test" "$root/syncer"
fi
export TOSYA_SYNC_BIN

wait_for_start() {
  local daemon owner
  for _ in {1..250}; do
    if [ -s "$STARTED" ] && read -r daemon < "$STARTED" &&
       read -r owner _ < "$live/state/sync.lock" && [ "$owner" = "$daemon" ] &&
       [ "/proc/$daemon/exe" -ef "$TOSYA_SYNC_BIN" ] && [ ! -e "$live/state/previous-sync" ]; then
      return 0
    fi
    sleep 0.02
  done
  abort 'updated daemon did not acquire the released lock'
}

wait_for_launch() {
  for _ in {1..150}; do
    [ ! -s "$STARTED" ] || return 0
    sleep 0.02
  done
  abort 'daemon launcher did not run'
}

mkdir -p "$live"/{state,ko,bin} "$staged"/{ko,bin}
cp module/{action,load,service,start-sync}.sh "$staged/"
sed "s|/data/adb/modules/tosya|$live|g" module/customize.sh > "$root/customize.sh"
touch "$live/ko/tosya.ko" "$staged/ko/android14-6.1_arm64_tosya.ko"
cp "$TOSYA_SYNC_BIN" "$live/bin/tosya-sync"
cat > "$staged/bin/tosya-sync" <<'EOF'
#!/bin/sh
if [ "$1" = ping ]; then
  [ ! -f "$STARTED.fail-ping" ]
  exit $?
fi
# Only the daemon needs to run for real in the Action regression.
if [ "$1" = --once ] || [ "$1" = status ]; then exit 0; fi
echo "$$" > "$STARTED"
while [ -e "$STARTED.pause" ]; do sleep 0.02; done
[ -e "$STARTED" ] || exit 0
exec "$TOSYA_SYNC_BIN" "$@"
EOF
echo '#!/bin/sh
echo 1' > "$root/getprop"
cat > "$root/insmod" <<'EOF'
#!/bin/sh
touch "$STARTED.insmod"
EOF
chmod +x "$root/getprop" "$root/insmod"
export PATH="$root:$PATH"

# The previous daemon must write a real snapshot before releasing the lock.
"$live/bin/tosya-sync" --quiet --state-dir "$live/state" &
pid=$!
for _ in {1..100}; do
  grep -q "^$pid 0 apks-v1$" "$live/state/sync.lock" 2>/dev/null && break
  sleep 0.02
done
grep -q "^$pid 0 apks-v1$" "$live/state/sync.lock"
"$TOSYA_SYNC_BIN" --once --state-dir "$live/state"
grep -q "^$pid 1 apks-v1$" "$live/state/sync.lock"
echo 'PASS a busy --once forwards the request to the running daemon'

uname() { if [ "$1" = -m ]; then echo aarch64; else echo 6.1.138-android14-11; fi; }
ui_print() { echo "$*"; }
abort() { echo "$*" >&2; exit 1; }
set_perm_recursive() { :; }
expect_reboot_update() (
  unset MODULE_HOT_INSTALL_REQUEST MODULE_HOT_RUN_SCRIPT
  # shellcheck source=/dev/null
  . "$root/customize.sh"
  [ "${MODULE_HOT_INSTALL_REQUEST:-}" != true ] || abort 'unsafe hot install requested'
  [ ! -e "$MODPATH/state/previous-sync" ]
  [ ! -e "$MODPATH/state/sync.lock" ]
  kill -0 "$pid"
)

# Older installers stage the update but never invoke a hot-install callback.
unset KSU_HAS_HOT_INSTALL MODULE_HOT_INSTALL_REQUEST MODULE_HOT_RUN_SCRIPT
export MODPATH=$root/legacy
cp -R "$staged" "$MODPATH"
# shellcheck source=/dev/null
. "$root/customize.sh"
[ "${MODULE_HOT_INSTALL_REQUEST:-}" != true ]
kill -0 "$pid"

# Simulate an installer and boot shell with no flock command.
mkdir "$root/no-flock"
for tool in grep head tail mkdir cp rm chmod cmp ln stat sleep sh date touch insmod getprop; do
  ln -s "$(command -v "$tool")" "$root/no-flock/$tool"
done
cp -R "$staged" "$root/no-probe"
: > "$live/state/sync.lock"
PATH="$root/no-flock" MODPATH=$root/no-probe KSU_HAS_HOT_INSTALL=true expect_reboot_update
echo 'PASS missing flock defers activation to reboot'

cp -R "$staged" "$root/legacy-lock"
echo "$pid 0" > "$live/state/sync.lock"
MODPATH=$root/legacy-lock KSU_HAS_HOT_INSTALL=true expect_reboot_update
echo "$pid 0 apks-v1" > "$live/state/sync.lock"
echo 'PASS daemon without APK transfer support defers activation to reboot'

cp -R "$staged" "$root/third"
cp -R "$staged" "$root/third-no-ping"
cp -R "$staged" "$root/idle-install"
export MODPATH=$staged KSU_HAS_HOT_INSTALL=true
# shellcheck source=/dev/null
. "$root/customize.sh"
[ "$MODULE_HOT_INSTALL_REQUEST" = true ]
[ -x "$staged/$MODULE_HOT_RUN_SCRIPT" ]
sleep 0.1
kill -0 "$pid" || abort 'staging terminated the live daemon before activation'
[ "$live/state/sync.lock" -ef "$MODPATH/state/sync.lock" ]

# Keep the old daemon stopped between ftruncate and pwrite of its lock state.
kill -STOP "$pid"
mv "$live" "$root/old"
mv "$MODPATH" "$live"
# Interrupt A -> B before its callback. Installing C must leave A's identity intact.
MODPATH=$root/third expect_reboot_update
touch "$STARTED.fail-ping"
MODPATH=$root/third-no-ping expect_reboot_update
[ "$(cat "$live/state/previous-sync")" = "$(stat -Lc '%d:%i' "/proc/$pid/exe")" ]
echo 'PASS overlapping update preserves the running executable and defers activation'

: > "$live/state/sync.lock"
# The callback's PATH can differ from the installer's after the directory swap.
PATH="$root/no-flock" sh "$live/$MODULE_HOT_RUN_SCRIPT"
for _ in {1..100}; do
  grep -q 'reboot required' "$live/state/sync.log" 2>/dev/null && break
  sleep 0.02
done
grep -q 'reboot required' "$live/state/sync.log" || abort 'missing callback fallback'
[ -f "$live/state/previous-sync" ]
[ ! -e "$STARTED" ]
kill -0 "$pid"
echo 'PASS callback without flock preserves the old daemon and avoids a blocked replacement'

# The old daemon still owns the lock. Action must not queue a waiter per tap.
rm "$STARTED.fail-ping"
for _ in 1 2 3; do
  sh "$live/action.sh" > /dev/null
  wait_for_launch
  read -r duplicate < "$STARTED"
  for _ in {1..100}; do
    [ -e "/proc/$duplicate/exe" ] || break
    sleep 0.02
  done
  [ ! -e "/proc/$duplicate/exe" ] || abort 'Action left a daemon waiting for the handoff'
  [ -f "$live/state/previous-sync" ] || abort 'Action consumed the pending handoff'
  rm "$STARTED"
done
kill -0 "$pid"
touch "$STARTED.fail-ping"
echo 'PASS repeated Action launches exit while the old daemon holds the lock'

# Keep the launch probe separate from the installed executable so the daemon
# can check its identity against the live module after the directory swap.
mv "$live/bin/tosya-sync" "$live/bin/launch"
ln -s "$(realpath "$TOSYA_SYNC_BIN")" "$live/bin/tosya-sync"
sed -i '/^[[:space:]]*exec /s|/bin/tosya-sync|/bin/launch|' "$live/$MODULE_HOT_RUN_SCRIPT"

expect_deferred_callback() {
  local reason=$1 callback_path=${2:-$PATH}
  : > "$live/state/sync.log"
  PATH="$callback_path" sh "$live/$MODULE_HOT_RUN_SCRIPT"
  for _ in {1..150}; do
    grep -q "$reason.*reboot required" "$live/state/sync.log" && break
    sleep 0.02
  done
  grep -q "$reason.*reboot required" "$live/state/sync.log" || abort "missing fallback for $reason"
  [ -f "$live/state/previous-sync" ] || abort 'lost pending handoff'
  [ ! -e "$STARTED" ] || abort 'unsafe replacement'
  kill -0 "$pid"
}

echo "$pid 0" > "$live/state/sync.lock"
expect_deferred_callback 'cannot transfer APK records'
echo "$pid 1 apks-v1" > "$live/state/sync.lock"
mkdir "$root/no-stat"
for tool in flock sleep sh; do
  ln -s "$(command -v "$tool")" "$root/no-stat/$tool"
done
expect_deferred_callback 'cannot verify previous daemon' "$root/no-stat"
echo 'PASS missing stat and unsupported lock format preserve the old daemon'

: > "$live/state/sync.lock"
sh "$live/$MODULE_HOT_RUN_SCRIPT"
sleep 0.2
[ ! -e "$STARTED.insmod" ] || abort 'hot callback tried to load the module again'
[ -f "$live/state/previous-sync" ] || abort 'lost handoff while sync.lock was empty'
[ ! -e "$STARTED" ]
echo "$pid 1 apks-v1" > "$live/state/sync.lock"
# Let the callback send SIGTERM while the old process still owns its lock.
sleep 1
[ -f "$live/state/previous-sync" ] || abort 'discarded handoff before lock release'
[ ! -e "$STARTED" ]
touch "$STARTED.pause"
kill -CONT "$pid"
wait "$pid"
pid=
wait_for_launch
# An Action already executing the previous binary can acquire the lock now.
cp "$live/state/previous-sync" "$root/expected.marker"
cp "$live/state/sync.lock" "$root/expected.lock"
timeout -k 1 2 "$root/old/bin/tosya-sync" --quiet --state-dir "$live/state" ||
  abort 'previous executable claimed the replacement daemon lock'
cmp "$root/expected.marker" "$live/state/previous-sync"
cmp "$root/expected.lock" "$live/state/sync.lock"
echo 'PASS previous Action executable leaves the handoff for the installed daemon'
rm "$STARTED.pause"
wait_for_start
[ ! -e "$live/state/previous-sync" ] || abort 'handoff marker survived retirement'
echo 'PASS hot update waits for a readable lock and shutdown without reloading the module'

# A duplicate callback can see the installed PID just before its owner
# removes the marker. Only the daemon decides whether publication succeeded.
cp "$root/expected.marker" "$live/state/previous-sync"
sh -c '. "$0"; wait' "$live/$MODULE_HOT_RUN_SCRIPT"
cmp "$root/expected.marker" "$live/state/previous-sync"
rm "$live/state/previous-sync"
echo 'PASS a duplicate callback leaves marker cleanup to the installed daemon'

# Keep this process separate so a pending TERM cannot affect the normal handoff.
stop_daemon
cp "$(command -v sleep)" "$root/old/bin/tosya-sync"
stat -c '%d:%i idle' "$root/old/bin/tosya-sync" > "$live/state/previous-sync"
exec 8> "$live/state/sync.lock"
flock -x 8
"$root/old/bin/tosya-sync" 60 &
pid=$!
exec 8>&-
for _ in {1..100}; do
  [ "/proc/$pid/exe" -ef "$root/old/bin/tosya-sync" ] && break
  sleep 0.02
done
[ "/proc/$pid/exe" -ef "$root/old/bin/tosya-sync" ]
kill -STOP "$pid"
echo "$pid 0 apks-v1" > "$live/state/sync.lock"
# BusyBox can provide sleep as a builtin. Skip the delay in this copy only.
sed 's/^    sleep 1$/    :/' "$live/$MODULE_HOT_RUN_SCRIPT" > "$live/fast.sh"
MODULE_HOT_RUN_SCRIPT=fast.sh expect_deferred_callback 'timed out waiting for sync.lock'
kill -CONT "$pid"
flock -w 3 "$live/state/sync.lock" true || abort 'TERM was never delivered'
wait "$pid" || [ "$?" -eq 143 ]
pid=
echo 'PASS a daemon that does not release its lock cannot strand the callback'

# The fake owner exits without a snapshot. Neither Action nor the replacement
# may consume the PID line or mistake a truncated lock for an idle installation.
expect_missing_snapshot() {
  local rc=0
  cp "$live/state/sync.lock" "$root/expected.lock"
  : > "$live/state/sync.log"
  timeout -k 1 3 "$TOSYA_SYNC_BIN" --state-dir "$live/state" --quiet \
    --log "$live/state/sync.log" "$@" || rc=$?
  [ "$rc" -eq 1 ] || abort 'accepted a missing daemon snapshot'
  grep -q 'cannot read pending APK records, reboot required' "$live/state/sync.log"
  cmp "$root/expected.lock" "$live/state/sync.lock"
  [ -f "$live/state/previous-sync" ] || abort 'lost marker after an interrupted handoff'
}
expect_missing_snapshot --wait-for-handoff
expect_missing_snapshot --once
expect_missing_snapshot
: > "$live/state/sync.lock"
expect_missing_snapshot --wait-for-handoff
echo 'PASS missing daemon snapshot preserves the marker and requires reboot'

# Only a free, empty lock allows the replacement to check kernel status.
rm "$live/state/previous-sync" "$STARTED.fail-ping"
(
  unset MODULE_HOT_INSTALL_REQUEST MODULE_HOT_RUN_SCRIPT
  MODPATH=$root/idle-install
  # shellcheck source=/dev/null
  . "$root/customize.sh"
  [ "$MODULE_HOT_INSTALL_REQUEST" = true ]
  grep -q ' idle$' "$MODPATH/state/previous-sync"
  cp "$MODPATH/state/previous-sync" "$live/state/"
)
touch "$STARTED.fail-ping"

# This host has no Tosya family. An idle marker alone cannot authorize startup.
expect_missing_snapshot --wait-for-handoff
expect_missing_snapshot --once
echo 'PASS idle handoff requires a readable kernel APK count'

# A standalone --once holds the lock without publishing a daemon PID.
exec 8> "$live/state/sync.lock"
flock -x 8
sh "$live/$MODULE_HOT_RUN_SCRIPT" 8>&-
sleep 4
[ -f "$live/state/previous-sync" ] || abort 'lost handoff during a long single sync'
[ ! -e "$STARTED" ]
printf 'apks-v1\n\0\0\0\0' >&8
exec 8>&-
wait_for_start
[ ! -e "$live/state/previous-sync" ] || abort 'handoff marker survived single sync'
echo 'PASS hot update starts the daemon after a long single sync without a PID'

# Force --once to acquire the lock after the probe but before the real daemon runs.
stop_daemon
stat -c '%d:%i idle' "$root/old/bin/tosya-sync" > "$live/state/previous-sync"
touch "$STARTED.pause"
sh "$live/$MODULE_HOT_RUN_SCRIPT"
wait_for_launch
read -r candidate < "$STARTED"
exec 8> "$live/state/sync.lock"
flock -xn 8 || abort 'failed to place the single sync after the lock probe'
rm "$STARTED.pause"
for _ in {1..100}; do
  [ -d "/proc/$candidate" ] || abort 'daemon exited after losing the lock race'
  for fd in /proc/"$candidate"/fd/*; do
    [ "$fd" -ef "$live/state/sync.lock" ] && break 2
  done
  sleep 0.02
done
[ "$fd" -ef "$live/state/sync.lock" ] || abort 'daemon did not try to acquire the busy lock'
sleep 0.2
[ "/proc/$candidate/exe" -ef "$TOSYA_SYNC_BIN" ] || abort 'daemon exited while the lock was busy'
[ -f "$live/state/previous-sync" ] || abort 'handoff completed without the lock'
printf 'apks-v1\n\0\0\0\0' >&8
exec 8>&-
wait_for_start
echo 'PASS daemon retries when a single sync wins the race after the lock probe'

# A reboot must recover from an interrupted handoff even without shell flock.
stop_daemon
stat -c '%d:%i' "$root/old/bin/tosya-sync" > "$live/state/previous-sync"
printf 'apks-v1\ntruncated' > "$live/state/sync.lock"
rc=0
timeout 3 "$TOSYA_SYNC_BIN" --state-dir "$live/state" --log "$live/state/sync.log" 2>/dev/null || rc=$?
[ "$rc" -eq 1 ] || abort 'accepted incomplete APK records'
grep -q 'cannot read pending APK records' "$live/state/sync.log"
[ -f "$live/state/previous-sync" ] || abort 'lost a damaged handoff before reboot'
echo 'PASS truncated APK state defers a hot restart to reboot'
PATH="$root/no-flock" sh "$live/service.sh"
[ -f "$STARTED.insmod" ] || abort 'boot service skipped the loader'
wait_for_start
echo 'PASS boot retries the loader and completes the handoff without shell flock'
