#!/system/bin/sh
umask 022
cd "${0%/*}" || exit 1
[ ! -f disable ] && [ ! -f remove ] || exit 0
mkdir -p state || exit 1
exec >>state/sync.log 2>&1
set_desc() {
  [ -f ./cleanup.sh ] && sh ./cleanup.sh --set-description "$1" >/dev/null 2>&1 || true
}
rm -f state/auto-disabled
if [ -f ./cleanup.sh ] && ! sh ./cleanup.sh --ensure-hook; then
  echo "[load] warning: failed to restore cleanup hook"
fi
set_desc "kernel⏳ sync⏳ | starting"
marker=state/previous-sync
pending=state/previous-sync.pending
: >> "$pending" || exit 1
if ! read -r boot_id < /proc/sys/kernel/random/boot_id || [ -z "$boot_id" ]; then
  echo "[load] cannot identify the running kernel, full reboot required"
  set_desc "kernel❌ sync❌ | 无法确认内核启动状态，请完整重启设备 / boot state unreadable, full reboot required"
  exit 1
fi

last_boot=
if [ -e state/boot-id ] && ! read -r last_boot < state/boot-id; then
  echo "[load] cannot read saved boot ID, full reboot required"
  set_desc "kernel❌ sync❌ | 无法确认内核启动状态，请完整重启设备 / boot state unreadable, full reboot required"
  exit 1
fi
if [ "$last_boot" = "$boot_id" ]; then
  # Reserve the decision first. A late hook cannot replace it with a snapshot.
  (set -C; echo unavailable > "$marker") 2>/dev/null || [ -f "$marker" ] || exit 1
  if grep -qx soft-reboot "$marker" && grep -qx restore "$pending"; then
    # Atomically consume the confirmation and let the daemon restore sync.lock.
    mv -f "$pending" "$marker"
    exit $?
  fi
  echo unavailable > "$pending"
  echo "[load] same kernel boot without a confirmed sync handoff, full reboot required"
  unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_CONFIG_FILE LD_DEBUG LD_DEBUG_OUTPUT
  if [ -x ./bin/viola ] &&
    /system/bin/env -i PATH=/system/bin:/system/xbin ./bin/viola ping --module-dir "$PWD" >/dev/null 2>&1; then
    set_desc "kernel✅ sync❌ | 软重启交接未完成，请完整重启设备 / handoff unconfirmed, full reboot required"
  else
    set_desc "kernel❌ sync❌ | 启动或交接未完成，请完整重启设备 / startup unconfirmed, full reboot required"
  fi
  exit 1
fi

# Record the attempt before insertion. A userspace restart retains the boot ID.
rm -f "$marker" &&
  printf '%s\n' "$boot_id" > state/boot-id.new &&
  mv -f state/boot-id.new state/boot-id || exit 1
. ./load.sh
tosya_load "$PWD" && rm -f "$pending"
