# Tosya

<img align="right" src="module/icon.png" width="220" alt="Tosya logo">

> [!NOTE]
> This project was formerly known as **`hma-uidfake`**. This repository is an actively maintained fork under [Rouyashiki](https://github.com/Rouyashiki) with a standalone, zero-dependency HMA / HMA-OSS rule synchronizer.

Tosya is an Android GKI kernel module companion for **Hide My Applist (HMA / HMA-OSS)**. It enforces your existing HMA hiding rules at the kernel level so hidden apps cannot be detected through UID or package-directory leaks. There is no separate UI to configure — rules are detected and synced automatically from your HMA / HMA-OSS setup.

## Requirements

- **Device**: ARM64 Android device running a supported GKI kernel (`android12-5.10`, `android13-5.10`, `android13-5.15`, `android14-5.15`, `android14-6.1`, `android15-6.6`, `android16-6.12`, or `android17-6.18`).
- **Root manager**: **KernelSU** or **APatch** recommended (Magisk is also supported via Tosya's authenticated `viola` loader).
- **App**: Hide My Applist (**HMA** or **HMA-OSS**) installed and configured.

## Installation & Migration

1. If you previously installed the legacy `hma-uidfake` module or conflicting `fgetpriority`, disable or uninstall them first and reboot.
2. Download the latest `Tosya-*-all-kmi-arm64.zip` from [Releases](https://github.com/Rouyashiki/Tosya/releases) and flash it in your root manager.
3. Reboot if your root manager prompts you. KernelSU loads Tosya immediately on a successful first hot install.

Release ZIPs check per-file SHA-256 checksums before extracting payloads, and `viola` authenticates the detached OpenPGP NIST P-521 signature, build-bound ELF notes, and canonical `module.prop` metadata across installation, kernel module loading (via embedded `lkmloader`), daemon startup, and every synchronization pass. Modified files or tampered module metadata fail closed (`viola❌`) and clear active hiding rules.

Tosya is mutually exclusive with `fgetpriority` (both the `fgetpriority` LKM and kernels built with `CONFIG_FGETPRIORITY=y`), because both patch `find_user` call sites. Before installing hooks, Tosya refuses to initialize if `fgetpriority` is already loaded or built in; once active, its module notifier rejects later `fgetpriority` loads with `-EBUSY` and surfaces `CONFLICT_BLOCKED` in `status`.

The installer selects the kernel module automatically when it finds a unique KMI match. If prompted, press **Volume Up** to cycle through the KMIs in the ZIP and **Volume Down** to confirm the one your kernel was built for. Installation stops after 120 seconds without a volume key press.

Once Tosya is running, rules sync automatically in the background whenever your HMA configuration or installed apps change.

Normal boot and KernelSU late load use the same guarded kernel-module loader. On each emulated soft reboot, Tosya asks the running sync daemon to exit once. The service stage resumes synchronization from its saved APK records after a confirmed handoff. If loading fails or the handoff cannot be confirmed, perform a full device reboot.

After disabling or uninstalling Tosya, **perform a full device reboot** to stop it. KernelSU skips `emulated-soft-reboot.sh` for disabled modules and modules marked for removal. A soft reboot leaves the kernel module loaded.

> [!TIP]
> Before inserting the module, the loader checks the previous boot's crash marker. Tosya disables itself if the marker remains. Boot completion clears the marker, with a 90-second fallback in `service.sh`.

## Usage & Troubleshooting

- Tap **Action** to request an immediate sync, inspect kernel status, and read the recent sync log.
- Use the update button in a compatible root manager or flash the newer ZIP manually. If your installed version predates the [update feed](https://tosyaupdates.rouyashiki.org/), install a recent build manually once. KernelSU can hot-update userspace when the installed `.ko` is unchanged. A changed `.ko`, a conflicting update, or an unconfirmed handoff requires a full device reboot.
- **Optional CLI** (`adb shell` as root, without `LD_*` environment variables: `su -c '/data/adb/modules/tosya/bin/tosya-sync <command>'`):
  - `status` — show live kernel status and active rule counts.
  - `explain <caller> <target>` — show what the local HMA rules would do for this pair and why.
  - `list <caller>` — list the installed packages that local HMA rules would hide from `<caller>`.
  - `--once` — run a single sync pass and exit.

`explain` and `list` read the local configuration even when `tosya.ko` is unavailable. Check `status` and the sync log to confirm the kernel received an update.

The module description shows `viola❌` when package signature or metadata integrity fails, and `kernel⚠️` (`[degraded]` in `status`) when the kernel reports missing capabilities or directory rules have no registered parents. Rule counts can still be nonzero. A dormant parent stays registered even when the live guard count is zero.

When VFS inlining removes direct fast-walk call sites, Tosya automatically uses directory compatibility if its required paths are verified. Selection depends on the running kernel's call paths across supported KMIs. `DIR_COMPAT` in `status` identifies that backend; kernels with usable direct hooks keep using them.

## Documentation & License

Technical internals and build instructions are available in the detailed documentation:

- [Design & Technical Details](docs/design.md)
- [Building from Source](docs/build.md)
- [Changelog](CHANGELOG.md)
- [LICENSE](LICENSE) (GPL-2.0)

## Rule synchronization diagnostics

Netlink v12 uploads the UID and directory rules as one transaction. A failed upload
keeps the previous complete rules. Status shows active package and UID relationship
counts separately from distinct names, together with the last failed stage and errno.
Kernel capability health and synchronization success are reported separately.

Capacity errors wait for changed rules, packages or Android users, or an Action
request. Temporary errors retry automatically. Action confirms the daemon's actual
result and returns failure when synchronization failed or could not be confirmed.

Updating from v11 or earlier requires a full reboot to load the v12 kernel module.
