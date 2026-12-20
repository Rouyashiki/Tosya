#!/system/bin/sh
# KernelSU calls this in place of post-fs-data on late load.
exec sh "${0%/*}/post-fs-data.sh"
