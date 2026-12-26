# Build

Use Linux with CMake 3.22+, GNU make, Ninja, Python 3, the matching DDK kernel tree and compiler
for each KMI, and an Android NDK (`r30` / `30.0.16248370` in CI) for cross-compiling `viola`
and `tosya-sync`.

Each KMI builds with its DDK compiler so that Clang CFI and shadow call stack instrumentation
match. Kbuild links the module and writes its objects into `build/kmi/<KMI>`, a directory holding
symlinks to `src/`. Host tests use the system compiler and linker from `getconf PATH`. Set
`CLANG_FORMAT` to select a specific formatter.

## Viola build context and ARM64 userspace tools

Install the certificate verification dependency (`python3 -m pip install -r scripts/requirements-viola.txt`),
prepare the Viola public build context (`official` profile uses the pinned Tosya signing subkey; local unsigned/test
packaging uses `--profile dev --key <DEV_P521_SUBKEY_FPR>`), cross-compile `viola` and `tosya-sync`
with the Android NDK, and freeze the `viola` loader digest before compiling kernel modules:

```sh
python3 scripts/viola.py prepare --out build/viola --profile official

cmake -S src/tools -B build/tools -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-31 \
  -DANDROID_STL=c++_static \
  -DCMAKE_BUILD_TYPE=Release \
  -DTOSYA_REQUIRE_VIOLA=ON \
  -DVIOLA_BUILD_DIR="$PWD/build/viola"
cmake --build build/tools --target viola tosya-sync --parallel "$(nproc)"

mkdir -p build/dist
cp build/tools/viola build/tools/tosya-sync build/dist/
"$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" --strip-all \
  build/dist/viola build/dist/tosya-sync
python3 scripts/viola.py loader --context build/viola --image build/dist/viola
```

## Kernel module build

With `build/viola` prepared and all default DDKs under `/opt/ddk`:

```sh
cmake -S . -B build -DDDK_ROOT=/opt/ddk -DVIOLA_BUILD_DIR="$PWD/build/viola"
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

## Module signing and packaging

Sign the Viola manifest, verify all payloads with `viola-host`, generate SHA-256 package integrity
checksums (`files.list` and `.sha256` sidecars), and assemble the flashable ZIP
(`Tosya-vX.X.X-YYYYY-all-kmi-arm64.zip`):

```sh
python3 scripts/pack-module.py \
  --ko-dir build/ko \
  --viola-bin build/dist/viola \
  --viola-context build/viola \
  --sync-bin build/dist/tosya-sync \
  --out-dir dist
```

## Loading

Install the ZIP through KernelSU, APatch, or Magisk and reboot if prompted. `customize.sh` selects the
matching KMI. On a first hot install, KernelSU runs the guarded loader and starts `tosya-sync`
as soon as it activates the module. Normal boot and late load use the same scripts.
A soft reboot resumes from a confirmed daemon handoff. If loading or the handoff fails,
perform a full device reboot. Logs are written to
`/data/adb/modules/tosya/state/sync.log`.

Kernel module loading is bound to `/data/adb/modules/tosya/bin/viola` and its embedded
`lkmloader` (`ksud insmod`, `apd insmod`, and direct `insmod` are rejected by kernel loader
admission). To load an installed module manually with diagnostics enabled for 60 seconds:

```sh
/system/bin/env -i PATH=/system/bin:/system/xbin \
  /data/adb/modules/tosya/bin/viola load --module-dir /data/adb/modules/tosya --debug 1
```

Replacing the running `tosya.ko` requires a full device reboot. KernelSU can activate a
userspace-only update when the installed `.ko` is unchanged and the handoff succeeds.

## uidbench

`uidbench` is an optional standalone timing-benchmark target (`cmake --build build/tools --target uidbench`,
not packaged in the release module ZIP). Push it to a test device and run it as an app uid with
hiding rules to compare hidden, absent, and unhooked lookup latency:

```sh
uidbench --hidden 10400,10401 --absent 10500 --rounds 200000 --block 64 --pin 4
```

## Host regression tests

Run the kernel-source host tests on Linux with Clang, Python and the sanitizers.

```sh
bash scripts/run-hosttest.sh
```

The suite also checks repeated directory publication and the soft-reboot callback's
process-identity checks. The latter can be run alone with `python3 scripts/test-soft-reboot.py`.

Build the v11 serializer, rule expansion and synchronizer tests with the host compiler.
The synchronizer test requires a fresh absolute temporary directory.

```sh
cmake -S src/tools -B build/tools-host -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build/tools-host --target tosya-sync rules_test netlink_test syncer_test
build/tools-host/rules_test
build/tools-host/netlink_test
test_dir=$(mktemp -d)
build/tools-host/syncer_test "$test_dir"
TOSYA_SYNC_BIN="$PWD/build/tools-host/tosya-sync" bash scripts/test-hot-update.sh
```

The directory transaction regression includes 33,149 combined relations and allocation
failure rollback. The v11 Netlink QEMU mode also exercises this dataset with six
protected parent directories and checks that an incomplete replacement retains it.
