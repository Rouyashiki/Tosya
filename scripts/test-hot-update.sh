#!/usr/bin/env bash
# Exercise installer staging, KernelSU's directory swap and the hot callback on Linux.
# Set TOSYA_SYNC_BIN to reuse a native host build of tosya-sync.
set -eu
cd "$(dirname "$0")/.."
root=$(mktemp -d)
live=$root/live
staged=$root/staged
export KSU=true
export TOSYA_ADB_DIR=$root/adb
export TOSYA_MODULE_DIR=$live
export TOSYA_UPDATE_DIR=$root/adb/modules_update/tosya
mkdir -p "$TOSYA_ADB_DIR"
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

mkdir -p "$staged"/{ko,bin}
cp module/{action,cleanup,first-install,load,post-fs-data,service,start-sync,uninstall}.sh "$staged/"
cp module/module.prop "$staged/"
sed "s|/data/adb/modules/tosya|$live|g" module/customize.sh > "$root/customize.sh"
touch "$staged/ko/android14-6.1_arm64_tosya.ko"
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
rm -f "$STARTED.fail-ping"
EOF
chmod +x "$root/getprop" "$root/insmod"
export PATH="$root:$PATH"

uname() { if [ "$1" = -m ]; then echo aarch64; else echo 6.1.138-android14-11; fi; }
ui_print() { echo "$*"; }
abort() { echo "$*" >&2; exit 1; }
set_perm_recursive() { :; }

# Start with the same directory activation and callback as a first KernelSU install.
export MODPATH=$root/fresh KSU_HAS_HOT_INSTALL=true
cp -R "$staged" "$MODPATH"
touch "$STARTED.fail-ping"
# shellcheck source=/dev/null
. "$root/customize.sh"
if [ "${MODULE_HOT_INSTALL_REQUEST:-}" != true ] || [ -z "${MODULE_HOT_RUN_SCRIPT:-}" ]; then
  abort 'first install did not request a startup callback'
fi
[ ! -e "$STARTED.insmod" ] || abort 'inserted the module before activation'
mv "$MODPATH" "$live"
sh "$live/$MODULE_HOT_RUN_SCRIPT"
wait_for_start
stop_daemon
rm "$STARTED.insmod"
echo 'PASS first hot install loads the module and starts sync after activation'

# The previous daemon must write a real snapshot before releasing the lock.
cp "$TOSYA_SYNC_BIN" "$live/bin/tosya-sync"
"$live/bin/tosya-sync" --quiet --state-dir "$live/state" &
pid=$!
for _ in {1..100}; do
  grep -q "^$pid 0 apks-v1$" "$live/state/sync.lock" 2>/dev/null && break
  sleep 0.02
done
grep -q "^$pid 0 apks-v1$" "$live/state/sync.lock"
if "$live/bin/tosya-sync" --once --state-dir "$live/state"; then
  abort 'sync succeeded without a kernel module'
fi
grep -q "^$pid 1 apks-v1$" "$live/state/sync.lock"
grep -Eq "^result-v2 [0-9a-f]{32} failed$" "$live/state/sync.lock"
echo 'PASS a busy --once forwards and reports the daemon failure'

expect_reboot_update() (
  unset MODULE_HOT_INSTALL_REQUEST MODULE_HOT_RUN_SCRIPT
  # shellcheck source=/dev/null
  . "$root/customize.sh"
  [ "${MODULE_HOT_INSTALL_REQUEST:-}" != true ] || abort 'unsafe hot install requested'
  [ -f "$MODPATH/state/previous-sync.pending" ]
  cmp /proc/sys/kernel/random/boot_id "$MODPATH/state/boot-id"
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
for tool in grep head tail mkdir cat cp rm chmod cmp ln mv stat sleep sh sync date touch insmod getprop; do
  ln -s "$(command -v "$tool")" "$root/no-flock/$tool"
done
cp -R "$staged" "$root/no-probe"
: > "$live/state/sync.lock"
PATH="$root/no-flock" MODPATH=$root/no-probe KSU_HAS_HOT_INSTALL=true expect_reboot_update
[ ! -e "$root/no-probe/state/sync.lock" ]
# A failed ping must not treat an update without flock as a fresh installation.
cp -R "$staged" "$root/no-probe-no-ping"
touch "$STARTED.fail-ping"
PATH="$root/no-flock" MODPATH=$root/no-probe-no-ping KSU_HAS_HOT_INSTALL=true expect_reboot_update
rm "$STARTED.fail-ping"
echo 'PASS missing flock defers activation to reboot'

cp -R "$staged" "$root/legacy-lock"
echo "$pid 0" > "$live/state/sync.lock"
MODPATH=$root/legacy-lock KSU_HAS_HOT_INSTALL=true expect_reboot_update
[ ! -e "$root/legacy-lock/state/sync.lock" ]
echo "$pid 0 apks-v1" > "$live/state/sync.lock"
echo 'PASS daemon without APK transfer support defers activation to reboot'

cp -R "$staged" "$root/third"
cp -R "$staged" "$root/third-no-ping"
cp -R "$staged" "$root/idle-install"
cp -R "$staged" "$root/conflict-template"
export MODPATH=$staged KSU_HAS_HOT_INSTALL=true
# shellcheck source=/dev/null
. "$root/customize.sh"
[ "$MODULE_HOT_INSTALL_REQUEST" = true ]
[ -x "$staged/$MODULE_HOT_RUN_SCRIPT" ]
sleep 0.1
kill -0 "$pid" || abort 'staging terminated the live daemon before activation'
[ "$live/state/sync.lock" -ef "$MODPATH/state/sync.lock" ]
cmp /proc/sys/kernel/random/boot_id "$MODPATH/state/boot-id"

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

# Action reports an ongoing handoff without launching a daemon.
rm "$STARTED.fail-ping"
sh "$live/action.sh" > "$root/action.log" && abort 'Action reported a successful sync during handoff'
grep -q 'handoff in progress' "$root/action.log"
grep -q 'Recent sync.log' "$root/action.log"
[ ! -e "$STARTED" ] && [ ! -e "$STARTED.insmod" ] && [ -f "$live/state/previous-sync" ]
kill -0 "$pid"
touch "$STARTED.fail-ping"
echo 'PASS Action reports a pending handoff without loading or starting a daemon'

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
  grep -q 'cannot read pending APK records, full reboot required' "$live/state/sync.log"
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
# The boot service must see a different kernel generation for this cold boot.
echo 00000000-0000-4000-8000-000000000000 > "$live/state/boot-id"
sed -i 's|/bin/tosya-sync|/bin/launch|' "$live/load.sh"
PATH="$root/no-flock" sh "$live/post-fs-data.sh"
[ -f "$STARTED.insmod" ] || abort 'boot stage skipped the loader'
rm "$STARTED.insmod"
PATH="$root/no-flock" sh "$live/service.sh"
[ ! -e "$STARTED.insmod" ] || abort 'service repeated kernel insertion'
wait_for_start
echo 'PASS full boot recovers from a damaged handoff without shell flock'

# A killed daemon must be relaunched by action.sh when no handoff is pending.
# Only stub the kernel ping probe since this host has no loaded tosya.ko.
read -r dead_pid < "$STARTED"
kill -KILL "$dead_pid"
wait "$dead_pid" 2>/dev/null || true
rm -f "$STARTED" "$STARTED.fail-ping"
sed 's|"\$CTL" ping|true|' "$live/action.sh" > "$live/action-recover.sh"
sh "$live/action-recover.sh" > "$root/action-recover.log" 2>&1 || true
wait_for_start
grep -q '^daemon-v1 ' "$live/state/sync.lock"
echo 'PASS Action restarts a dead background daemon when module is active'

# Exercise cleanup hook installation, soft/full reboot handling, crash-guard alert, and uninstall.
stop_daemon
hook=$TOSYA_ADB_DIR/service.d/.tosyacleanup.sh
[ -f "$live/module.prop.orig" ] || abort 'missing module.prop.orig after install'
[ -x "$hook" ] || abort 'missing executable cleanup hook after install'

sh "$live/cleanup.sh" --set-description 'kernel✅ sync✅ | HMA-OSS: 1 target app, 2 hidden pkgs'
touch "$live/disable"
cp /proc/sys/kernel/random/boot_id "$live/state/boot-id"
sh "$hook"
grep -q 'disabled⏸️' "$live/module.prop" || abort 'soft reboot did not show disabled notice'
[ -x "$hook" ] || abort 'soft reboot prematurely removed cleanup hook'
echo 'PASS cleanup hook warns on soft reboot while disabled and keeps itself installed'

echo 00000000-0000-4000-8000-000000000000 > "$live/state/boot-id"
sh "$hook"
cmp "$live/module.prop.orig" "$live/module.prop" || abort 'full reboot did not restore module.prop'
[ ! -e "$hook" ] || abort 'full reboot did not remove cleanup hook'
echo 'PASS cleanup hook restores module.prop.orig and self-deletes after full reboot'

rm -f "$live/disable" "$live/state/booting" "$live/state/previous-sync.pending"
echo 00000000-0000-4000-8000-000000000000 > "$live/state/boot-id"
PATH="$root/no-flock" sh "$live/post-fs-data.sh"
[ -x "$hook" ] || abort 'post-fs-data did not reinstall missing cleanup hook'
echo 'PASS post-fs-data restores missing cleanup hook with restricted PATH'

rm -f "$live/state/previous-sync.pending"
touch "$STARTED.fail-ping" "$live/state/booting"
echo 00000000-0000-4000-8000-000000000000 > "$live/state/boot-id"
if PATH="$root/no-flock" sh "$live/post-fs-data.sh"; then
  abort 'crash-guard did not abort load'
fi
[ -f "$live/disable" ] || abort 'crash-guard did not create disable marker'
[ -s "$live/state/auto-disabled" ] || abort 'crash-guard did not record auto-disabled boot_id'
grep -q 'startup❌' "$live/module.prop" || abort 'crash-guard did not update module description'
grep -q 'auto-disabled' "$live/module.prop" || abort 'crash-guard description missing reason'
sh "$hook"
grep -q 'startup❌' "$live/module.prop" || abort 'cleanup hook overwrote same-boot crash alert'
[ -x "$hook" ] || abort 'cleanup hook removed itself during crash-guard boot'
echo 00000000-0000-4000-8000-000000000001 > "$live/state/auto-disabled"
echo 00000000-0000-4000-8000-000000000001 > "$live/state/boot-id"
sh "$hook"
cmp "$live/module.prop.orig" "$live/module.prop" || abort 'next reboot did not clear crash alert'
[ ! -e "$live/state/auto-disabled" ] || abort 'next reboot kept auto-disabled marker'
[ ! -e "$hook" ] || abort 'next reboot kept cleanup hook after restoring crash alert'
echo 'PASS crash-guard keeps alert for current boot and restores after next full reboot'

rm -f "$live/disable"
sh "$live/cleanup.sh" --install-hook
[ -x "$hook" ] || abort 'failed to reinstall hook before zero-byte recovery test'
for leftover in "$TOSYA_ADB_DIR"/.tosyacleanup.tmp.* "$TOSYA_ADB_DIR/service.d"/.tosyacleanup.tmp.*; do
  [ ! -e "$leftover" ] || abort "left temporary hook file: $leftover"
done
touch "$live/disable"
: > "$live/module.prop"
echo 00000000-0000-4000-8000-000000000002 > "$live/state/boot-id"
sh "$hook"
cmp "$live/module.prop.orig" "$live/module.prop" || abort 'failed to recover zero-byte module.prop'
[ ! -e "$hook" ] || abort 'kept cleanup hook after zero-byte module.prop recovery'
echo 'PASS cleanup hook recovers a zero-byte module.prop from module.prop.orig'

rm -f "$live/disable"
sh "$live/cleanup.sh" --install-hook
[ -x "$hook" ] || abort 'failed to reinstall hook before uninstall test'
sh "$live/uninstall.sh"
[ ! -e "$hook" ] || abort 'uninstall.sh did not remove cleanup hook'
echo 'PASS uninstall.sh removes cleanup hook'

# Exercise fgetpriority mutual-exclusion conflict detection in customize.sh and load.sh.
fgp_dir=$TOSYA_ADB_DIR/modules/fgetpriority
fgp_mods=$root/fake_proc_modules
fgp_cfg=$root/fake_config.gz
fgp_sys=$root/fake_sys_module
mkdir -p "$fgp_dir" "$fgp_sys"
: > "$fgp_mods"
if (
  unset MODULE_HOT_INSTALL_REQUEST MODULE_HOT_RUN_SCRIPT
  export MODPATH=$root/conflict-enabled KSU_HAS_HOT_INSTALL=true
  export TOSYA_PROC_MODULES=$fgp_mods TOSYA_PROC_CONFIG=$root/missing_cfg TOSYA_SYS_MODULE_DIR=$fgp_sys
  cp -R "$root/conflict-template" "$MODPATH"
  # shellcheck source=/dev/null
  . "$root/customize.sh"
) > "$root/conflict-enabled.log" 2>&1; then
  abort 'customize.sh allowed install while fgetpriority module was enabled'
fi
grep -q 'Conflict: fgetpriority is enabled' "$root/conflict-enabled.log"
[ ! -e "$hook" ] || abort 'customize.sh installed cleanup hook before conflict abort'

rm -rf "$fgp_dir"
fgp_upd=$TOSYA_ADB_DIR/modules_update/fgetpriority
mkdir -p "$fgp_upd"
if (
  unset MODULE_HOT_INSTALL_REQUEST MODULE_HOT_RUN_SCRIPT
  export MODPATH=$root/conflict-staged KSU_HAS_HOT_INSTALL=true
  export TOSYA_PROC_MODULES=$fgp_mods TOSYA_PROC_CONFIG=$root/missing_cfg TOSYA_SYS_MODULE_DIR=$fgp_sys
  cp -R "$root/conflict-template" "$MODPATH"
  # shellcheck source=/dev/null
  . "$root/customize.sh"
) > "$root/conflict-staged.log" 2>&1; then
  abort 'customize.sh allowed install while fgetpriority was staged in modules_update'
fi
grep -q 'Conflict: fgetpriority is enabled' "$root/conflict-staged.log"
rm -rf "$fgp_upd"

printf 'CONFIG_ARM64=y\nCONFIG_FGETPRIORITY=y\n' | gzip -c > "$fgp_cfg"
if (
  unset MODULE_HOT_INSTALL_REQUEST MODULE_HOT_RUN_SCRIPT
  export MODPATH=$root/conflict-builtin KSU_HAS_HOT_INSTALL=true
  export TOSYA_PROC_MODULES=$fgp_mods TOSYA_PROC_CONFIG=$fgp_cfg TOSYA_SYS_MODULE_DIR=$fgp_sys
  cp -R "$root/conflict-template" "$MODPATH"
  # shellcheck source=/dev/null
  . "$root/customize.sh"
) > "$root/conflict-builtin.log" 2>&1; then
  abort 'customize.sh allowed install with built-in CONFIG_FGETPRIORITY=y'
fi
grep -q 'CONFIG_FGETPRIORITY=y' "$root/conflict-builtin.log"

mkdir -p "$fgp_dir"
touch "$fgp_dir/disable"
printf 'fgetpriority 16384 0 - Live 0x0000000000000000 (OE)\n' > "$fgp_mods"
(
  unset MODULE_HOT_INSTALL_REQUEST MODULE_HOT_RUN_SCRIPT
  export MODPATH=$root/conflict-live KSU_HAS_HOT_INSTALL=true
  export TOSYA_PROC_MODULES=$fgp_mods TOSYA_PROC_CONFIG=$root/missing_cfg TOSYA_SYS_MODULE_DIR=$fgp_sys
  cp -R "$root/conflict-template" "$MODPATH"
  rm -rf "$live"
  touch "$STARTED.fail-ping"
  # shellcheck source=/dev/null
  . "$root/customize.sh"
  [ "${MODULE_HOT_INSTALL_REQUEST:-}" != true ] || abort 'requested hot install while fgetpriority was loaded'
) > "$root/conflict-live.log" 2>&1
grep -q 'still loaded in the running kernel' "$root/conflict-live.log"
echo 'PASS customize.sh blocks enabled/built-in fgetpriority and defers hot install when loaded'

mkdir -p "$live"
cp -R "$root/conflict-template"/. "$live/"
chmod 0755 "$live"/*.sh "$live/bin"/*
cp "$live/module.prop" "$live/module.prop.orig"
mkdir -p "$live/state"
touch "$live/ko/tosya.ko" "$STARTED.fail-ping"
rm -f "$STARTED.insmod" "$live/state/booting" "$live/state/previous-sync.pending"
echo 00000000-0000-4000-8000-000000000003 > "$live/state/boot-id"
if TOSYA_PROC_MODULES=$fgp_mods TOSYA_PROC_CONFIG=$root/missing_cfg TOSYA_SYS_MODULE_DIR=$fgp_sys \
  sh "$live/post-fs-data.sh"; then
  abort 'post-fs-data.sh loaded Tosya while fgetpriority was active'
fi
[ ! -e "$STARTED.insmod" ] || abort 'loader called insmod despite loaded fgetpriority'
[ ! -e "$live/state/booting" ] || abort 'conflict refusal left crash-guard marker behind'
grep -q 'conflict❌' "$live/module.prop" || abort 'conflict refusal did not update module.prop'
grep -q 'conflict: fgetpriority (loaded module)' "$live/state/sync.log"

: > "$fgp_mods"
cp "$live/module.prop.orig" "$live/module.prop"
rm -f "$live/state/previous-sync.pending" "$live/state/sync.log"
echo 00000000-0000-4000-8000-000000000004 > "$live/state/boot-id"
if TOSYA_PROC_MODULES=$fgp_mods TOSYA_PROC_CONFIG=$fgp_cfg TOSYA_SYS_MODULE_DIR=$fgp_sys \
  sh "$live/post-fs-data.sh"; then
  abort 'post-fs-data.sh loaded Tosya with built-in CONFIG_FGETPRIORITY=y'
fi
[ ! -e "$STARTED.insmod" ] || abort 'loader called insmod despite built-in CONFIG_FGETPRIORITY=y'
grep -q 'conflict❌' "$live/module.prop" || abort 'built-in conflict did not update module.prop'
grep -q 'CONFIG_FGETPRIORITY=y' "$live/state/sync.log"
echo 'PASS load.sh refuses to load on active or built-in fgetpriority without arming crash-guard'
