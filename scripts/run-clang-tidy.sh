#!/usr/bin/env bash
# Run clang-tidy over userspace tools (when NDK is present or --userspace)
# and/or kernel module sources (when build/kmi/* is present or --kernel).
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD

run_userspace=auto
run_kernel=auto
kernel_kmi=""

while [ "$#" -gt 0 ]; do
  case "$1" in
  --userspace)
    run_userspace=yes
    run_kernel=no
    ;;
  --kernel)
    run_userspace=no
    run_kernel=yes
    if [ "${2:-}" != "" ] && [[ "$2" != --* ]]; then
      kernel_kmi=$2
      shift
    fi
    ;;
  --all)
    run_userspace=yes
    run_kernel=yes
    ;;
  *)
    echo "usage: $0 [--userspace | --kernel [KMI] | --all]" >&2
    exit 2
    ;;
  esac
  shift
done

ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK:-${ANDROID_NDK_ROOT:-}}}"
if [ -z "$ndk" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "${ANDROID_HOME}/ndk" ]; then
  ndk="$(find "${ANDROID_HOME}/ndk" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
fi

rc=0
ran=0
jobs="$(nproc 2>/dev/null || echo 4)"

if [ "$run_userspace" = yes ] || { [ "$run_userspace" = auto ] && [ -n "$ndk" ] && [ -d "$ndk" ]; }; then
  ran=1
  urc=0
  if [ -z "$ndk" ] || [ ! -f "$ndk/build/cmake/android.toolchain.cmake" ]; then
    echo "ANDROID_NDK_HOME/ANDROID_NDK is required for userspace clang-tidy" >&2
    exit 1
  fi
  echo "== userspace (src/tools via CMake + clang-tidy)"
  if [ ! -f "$root/build/viola/viola_build.h" ]; then
    python3 "$root/scripts/viola.py" prepare \
      --out "$root/build/viola" \
      --profile official \
      --build-config "api=31;strip=1;tidy=1" || urc=1
  fi
  if [ "$urc" -eq 0 ]; then
    cmake -S "$root/src/tools" -B "$root/build/tidy/userspace" -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
      -DANDROID_ABI=arm64-v8a \
      -DANDROID_PLATFORM=android-31 \
      -DANDROID_STL=c++_static \
      -DCMAKE_BUILD_TYPE=Release \
      -DTOSYA_REQUIRE_VIOLA=ON \
      -DVIOLA_BUILD_DIR="$root/build/viola" \
      -DTOSYA_ENABLE_CLANG_TIDY=ON || urc=1
  fi
  if [ "$urc" -eq 0 ]; then
    cmake --build "$root/build/tidy/userspace" --target viola uidbench tosya-sync --parallel "$jobs" || urc=1
  fi
  if [ "$urc" -ne 0 ]; then
    rc=1
  fi
fi

if [ "$run_kernel" = yes ] || [ "$run_kernel" = auto ]; then
  if [ -z "$kernel_kmi" ]; then
    candidates=("$root"/build/kmi/android*-*)
    if [ -d "${candidates[0]:-}" ]; then
      kernel_kmi="${candidates[0]##*/}"
    fi
  fi

  if [ -n "$kernel_kmi" ]; then
    ran=1
    krc=0
    ddk_root="${DDK_ROOT:-/opt/ddk}"
    clang_tidy="${CLANG_TIDY:-clang-tidy}"
    base_kmi="${kernel_kmi%-kg[0-9]*}"
    if [ -d "$ddk_root/kdir/$kernel_kmi" ]; then
      kdir="$ddk_root/kdir/$kernel_kmi"
    elif [ -n "${KDIR:-}" ] && [ -d "$KDIR" ] && { [ "$(basename "$KDIR")" = "$kernel_kmi" ] || [ "$(basename "$KDIR")" = "$base_kmi" ]; }; then
      kdir="$KDIR"
    else
      kdir="$ddk_root/kdir/$base_kmi"
    fi
    echo "== kernel (compile database from kbuild .cmd files of $kernel_kmi)"
    db="$root/build/tidy/kernel/compile_commands.json"
    python3 scripts/kbuild-compile-commands.py "$kernel_kmi" "$db" \
      --stage-dir "$root/build/kmi/$kernel_kmi" || krc=1
    if [ "$krc" -eq 0 ]; then
      mapfile -d '' -t kernel_files < <(python3 - "$db" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as fh:
    for entry in json.load(fh):
        sys.stdout.buffer.write(entry["file"].encode("utf-8") + b"\0")
PY
      )
      wait "$!" || krc=1
    fi
    if [ "$krc" -eq 0 ]; then
      (cd "$kdir" &&
        "$clang_tidy" -p "$root/build/tidy/kernel" --warnings-as-errors='*' "${kernel_files[@]}") || krc=1
    fi
    if [ "$krc" -ne 0 ]; then
      rc=1
    fi
  elif [ "$run_kernel" = yes ]; then
    echo "no build/kmi/* -- build the module first" >&2
    exit 1
  fi
fi

if [ "$ran" -eq 0 ]; then
  echo "nothing to check: set ANDROID_NDK_HOME or build build/kmi/* first" >&2
  exit 1
fi

exit "$rc"
