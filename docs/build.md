# Build

Use Linux with CMake 3.22+, GNU make, Ninja, Python 3, the matching DDK kernel tree and compiler
for each KMI, and an Android NDK (`r30` / `30.0.16248370` in CI) for cross-compiling `tosya-sync`
and `uidbench`.

Each KMI builds with its DDK compiler so that Clang CFI and shadow call stack instrumentation
match. Kbuild links the module and writes its objects into `build/kmi/<KMI>`, a directory holding
symlinks to `src/`. Host tests use the system compiler and linker from `getconf PATH`. Set
`CLANG_FORMAT` to select a specific formatter.

## Kernel module build

With all default DDKs under `/opt/ddk`:

```sh
cmake -S . -B build -DDDK_ROOT=/opt/ddk
cmake --build build --target ko -j8
```

Every KMI is built: `android12-5.10`, `android13-5.10`, `android13-5.15`, `android14-5.15`,
`android14-6.1`, `android15-6.6`, `android16-6.12`, `android17-6.18-kg5`, and
`android17-6.18-kg6`. Built `.ko` files are placed in `build/ko/`.

## Separate KMI builds

For environments with one DDK each, CMake and CI share `scripts/build-kmi.sh`:

| KMI | DDK compiler |
| --- | --- |
| android12-5.10 | clang-r416183b |
| android13-5.10 | clang-r450784e |
| android13-5.15 | clang-r450784e |
| android14-5.15 | clang-r487747c |
| android14-6.1 | clang-r487747c |
| android15-6.6 | clang-r510928 |
| android16-6.12 | clang-r536225 |
| android17-6.18-kg5 | clang-r584948c |
| android17-6.18-kg6 | clang-r596125 |

For example, run this inside the 6.1 build environment:

```sh
TOSYA_KBUILD_JOBS=8 bash scripts/build-kmi.sh \
  android14-6.1 clang-r487747c \
  build/kmi/android14-6.1 build/ko/android14-6.1_arm64_tosya.ko
```

To keep kernel diagnostics enabled, append `1` after the output filename as the fifth argument
to `scripts/build-kmi.sh`. For CMake builds, pass `-DTOSYA_DEBUG=ON` when configuring the build.
Normal builds leave diagnostics off. The `debug=1` module parameter enables them for 60 seconds
after load.

## Userspace tools and module packaging

Cross-compile `tosya-sync` and `uidbench` with the Android NDK:

```sh
cmake -S src/tools -B build/tools -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-31 \
  -DANDROID_STL=c++_static \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build/tools --target tosya-sync uidbench --parallel "$(nproc)"
```

Package all 9 KMI `.ko` files, `tosya-sync`, `uidbench`, and `module/` scripts into a flashable
ZIP (`Tosya-vX.X.X-YYYYY-all-kmi-arm64.zip`):

```sh
python3 scripts/pack-module.py \
  --ko-dir build/ko \
  --sync-bin build/tools/tosya-sync \
  --uidbench build/tools/uidbench \
  --out-dir dist
```

## Loading

Install the ZIP through KernelSU, APatch, or Magisk and reboot. `customize.sh` selects the
matching KMI. `post-fs-data.sh` loads early with a 1-boot crash guard; `service.sh` retries if
needed and starts the `tosya-sync` daemon. Logs are written to
`/data/adb/modules/tosya/state/sync.log`.

For manual loading from a root shell on a boot without the module active:

```sh
/data/adb/ksud insmod /data/local/tmp/tosya.ko
```

Published callsite hooks pin the module until reboot, so updating `tosya.ko` requires a reboot to
replace the active module in RAM.

## uidbench

`uidbench` is packaged alongside `tosya-sync` under `bin/uidbench`. Run it as an app uid with
hiding rules to compare hidden, absent, and unhooked lookup latency:

```sh
uidbench --hidden 10400,10401 --absent 10500 --rounds 200000 --block 64 --pin 4
```
