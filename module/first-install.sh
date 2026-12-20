#!/system/bin/sh
MODDIR=${0%/*}
if ! sh "$MODDIR/post-fs-data.sh"; then
  echo "! Tosya failed to load. Check state/sync.log and perform a full reboot."
  exit 1
fi
exec sh "$MODDIR/service.sh"
