# Tosya

ARM64 Android GKI kernel module (`tosya.ko`) for kernel-side UID existence and package data-directory hiding, paired with `tosya-sync`, a zero-dependency C++20 daemon that synchronizes Hide My Applist (HMA / HMA-OSS) rules over Generic Netlink v9. Maintained under [Rouyashiki](https://github.com/Rouyashiki).

## Components

- `tosya.ko`: Unified ARM64 callsite `BL` hook engine (`find_user`, `commit_creds`, `lookup_fast`, `unlock_new_inode`, `evict`) covering `android12-5.10`, `android13-5.10`, `android13-5.15`, `android14-5.15`, `android14-6.1`, `android15-6.6`, `android16-6.12`, `android17-6.18-kg5`, and `android17-6.18-kg6`.
- `tosya-sync`: Event-driven HMA / HMA-OSS synchronizer and CLI (`ping`, `status`, `refresh`, `explain`, `list`) reading Android ABX and text `packages.xml`.

## Installation

- **Requirements**: ARM64 device running a supported GKI kernel; KernelSU or APatch recommended (Magisk supported with fallback `insmod`).
- Flash the module ZIP (`Tosya-vX.X.X-YYYYY-all-kmi-arm64.zip`) in your root manager and reboot.
- Tap **Action** in the manager to inspect live kernel status, view recent logs, or trigger an immediate HMA sync.

## Documentation & License

- [Design](docs/design.md)
- [Build](docs/build.md)
- [Changelog](CHANGELOG.md)
- [LICENSE](LICENSE) (GPL-2.0)
