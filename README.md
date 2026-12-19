# Tosya

<img align="right" src="module/icon.png" width="220" alt="Tosya logo">

> [!NOTE]
> This project was formerly known as **`hma-uidfake`**. This repository is an actively maintained fork under [Rouyashiki](https://github.com/Rouyashiki) with a standalone, zero-dependency HMA / HMA-OSS rule synchronizer.

Tosya is an Android GKI kernel module companion for **Hide My Applist (HMA / HMA-OSS)**. It enforces your existing HMA hiding rules at the kernel level so hidden apps cannot be detected through UID or package-directory leaks. There is no separate UI to configure — rules are detected and synced automatically from your HMA / HMA-OSS setup.

## Requirements

- **Device**: ARM64 Android device running a supported GKI kernel (`android12-5.10`, `android13-5.10`, `android13-5.15`, `android14-5.15`, `android14-6.1`, `android15-6.6`, `android16-6.12`, or `android17-6.18`).
- **Root manager**: **KernelSU** or **APatch** recommended (Magisk is supported on a best-effort basis via plain `insmod`).
- **App**: Hide My Applist (**HMA** or **HMA-OSS**) installed and configured.

## Installation & Migration

1. If you previously installed the legacy `hma-uidfake` module, disable or uninstall it first.
2. Download the latest `Tosya-*-all-kmi-arm64.zip` from [Releases](https://github.com/Rouyashiki/Tosya/releases) and flash it in your root manager.
3. Reboot your device.

The installer selects the kernel module automatically when it finds a unique KMI match. If prompted, press **Volume Up** to cycle through the KMIs in the ZIP and **Volume Down** to confirm the one your kernel was built for. Installation stops after 120 seconds without a volume key press.

After booting, rules sync automatically in the background whenever your HMA configuration or installed apps change.

> [!TIP]
> Tosya disables itself on the next boot if its early-boot marker is still present. The marker is cleared at boot completion or after `service.sh` has waited 90 seconds, whichever comes first. Manual loads do not set the marker.

## Usage & Troubleshooting

- **Check status & force sync**: Tap **Action** on the Tosya module in your root manager to inspect live kernel status, view recent sync logs, and trigger an immediate HMA sync (or load immediately on a fresh KernelSU install).
- **Updating**: Use the update button in a compatible root manager or flash the newer ZIP manually. If your installed version predates the [update feed](https://tosyaupdates.rouyashiki.org/), install a recent build manually once. Reboot if the kernel module changes or if the installer or sync log reports that the running daemon cannot hand over its state.
- **Optional CLI** (root shell: `su -c /data/adb/modules/tosya/bin/tosya-sync <command>`):
  - `status` — show live kernel status and active rule counts.
  - `explain <caller> <target>` — show what the local HMA rules would do for this pair and why.
  - `list <caller>` — list the installed packages that local HMA rules would hide from `<caller>`.
  - `--once` — run a single sync pass and exit.

`explain` and `list` read the local configuration even when `tosya.ko` is unavailable. Check `status` and the sync log to confirm the kernel received an update.

The module description and `status` show `[degraded]` when the kernel reports missing capabilities or directory rules have no registered parents. Rule counts can still be nonzero. A dormant parent stays registered even when the live guard count is zero.

When VFS inlining removes direct fast-walk call sites, Tosya automatically uses directory compatibility if its required paths are verified. Selection depends on the running kernel's call paths across supported KMIs. `DIR_COMPAT` in `status` identifies that backend; kernels with usable direct hooks keep using them.

## Documentation & License

Technical internals and build instructions are available in the detailed documentation:

- [Design & Technical Details](docs/design.md)
- [Building from Source](docs/build.md)
- [Changelog](CHANGELOG.md)
- [LICENSE](LICENSE) (GPL-2.0)
