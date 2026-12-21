#!/usr/bin/env python3
"""Assemble a flashable KernelSU / APatch / Magisk module zip for tosya."""
import argparse
import pathlib
import re
import stat
import subprocess
import zipfile

SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
FULL_VERSION_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$")
EXPECTED_KMIS = (
    "android12-5.10",
    "android13-5.10",
    "android13-5.15",
    "android14-5.15",
    "android14-6.1",
    "android15-6.6",
    "android16-6.12",
    "android17-6.18-kg5",
    "android17-6.18-kg6",
)


def add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes, mode: int) -> None:
    zi = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # UNIX
    zi.external_attr = (stat.S_IFREG | mode) << 16
    zf.writestr(zi, data)


def read_lf(path: pathlib.Path) -> bytes:
    raw = path.read_bytes()
    if b"\r" in raw:
        raw = raw.replace(b"\r\n", b"\n")
    return raw


def git_output(root: pathlib.Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-c", f"safe.directory={root}", "-C", str(root), *args],
        text=True,
        encoding="utf-8",
        stderr=subprocess.DEVNULL,
    ).strip()


def find_latest_tag(root: pathlib.Path, module_dir: pathlib.Path) -> str:
    for git_args in (
        ("tag", "--merged", "HEAD", "--sort=-v:refname"),
        ("tag", "--list", "--sort=-v:refname"),
    ):
        try:
            out = git_output(root, *git_args)
        except (subprocess.CalledProcessError, FileNotFoundError):
            out = ""
        for line in out.splitlines():
            tag = line.strip()
            if SEMVER_TAG_RE.fullmatch(tag):
                return tag

    prop_path = module_dir / "module.prop"
    if prop_path.is_file():
        prop_text = read_lf(prop_path).decode("utf-8")
        m = re.search(r"^version=(.+)$", prop_text, re.MULTILINE)
        if m:
            base = re.sub(r"-[0-9]+$", "", m.group(1).strip())
            if SEMVER_TAG_RE.fullmatch(base):
                return base

    raise SystemExit("cannot determine base semantic tag vX.X.X from git tags or module.prop")


def compute_version(
    root: pathlib.Path,
    module_dir: pathlib.Path,
    version_override: str | None,
    code_override: int | None,
) -> tuple[str, int]:
    cleaned_version = (
        version_override.strip() if version_override is not None else None
    )
    if code_override is not None:
        version_code = code_override
    elif cleaned_version is not None and FULL_VERSION_RE.fullmatch(cleaned_version):
        version_code = int(cleaned_version.rsplit("-", 1)[1])
    else:
        try:
            count_str = git_output(root, "rev-list", "--count", "HEAD")
            version_code = int(count_str) + 10000
        except (subprocess.CalledProcessError, FileNotFoundError, ValueError) as exc:
            raise SystemExit(f"failed to compute git commit count: {exc}") from exc

    if cleaned_version is None:
        base_tag = find_latest_tag(root, module_dir)
        version_name = f"{base_tag}-{version_code}"
    else:
        version_name = cleaned_version

    if not FULL_VERSION_RE.fullmatch(version_name):
        raise SystemExit(f"invalid module version '{version_name}' (expected vX.X.X-YYYYY)")
    if version_code < 10000:
        raise SystemExit(f"invalid versionCode {version_code} (expected >= 10000)")
    if not version_name.endswith(f"-{version_code}"):
        raise SystemExit(
            f"version '{version_name}' does not match versionCode {version_code}"
        )
    return version_name, version_code


def stamp_module_prop(raw: bytes, version_name: str, version_code: int) -> bytes:
    text = raw.replace(b"\r\n", b"\n").decode("utf-8")
    text, ver_n = re.subn(
        r"^version=.*$", f"version={version_name}", text, flags=re.MULTILINE
    )
    text, code_n = re.subn(
        r"^versionCode=.*$",
        f"versionCode={version_code}",
        text,
        flags=re.MULTILINE,
    )
    if ver_n != 1 or code_n != 1:
        raise SystemExit(
            f"module.prop must contain exactly one version= and versionCode= (got {ver_n}, {code_n})"
        )
    return text.encode("utf-8")


def main() -> None:
    root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ko-dir", type=pathlib.Path, default=root / "build/ko")
    ap.add_argument(
        "--sync-bin", type=pathlib.Path, default=root / "build/dist/tosya-sync"
    )
    ap.add_argument(
        "--uidbench", type=pathlib.Path, default=root / "build/dist/uidbench"
    )
    ap.add_argument("--module-dir", type=pathlib.Path, default=root / "module")
    ap.add_argument("--out-dir", type=pathlib.Path, default=root / "build/dist")
    ap.add_argument("--out", type=pathlib.Path, default=None)
    ap.add_argument("--version", default=None)
    ap.add_argument("--version-code", type=int, default=None)
    ap.add_argument("--print-version", action="store_true")
    args = ap.parse_args()

    version_name, version_code = compute_version(
        root, args.module_dir, args.version, args.version_code
    )
    if args.print_version:
        print(f"VERSION_NAME={version_name}")
        print(f"VERSION_CODE={version_code}")
        return

    out_zip = args.out or (args.out_dir / f"Tosya-{version_name}-all-kmi-arm64.zip")

    kos = sorted(args.ko_dir.glob("*_arm64_tosya.ko"))
    expected_names = {f"{kmi}_arm64_tosya.ko" for kmi in EXPECTED_KMIS}
    actual_names = {ko.name for ko in kos}
    if actual_names != expected_names:
        missing = sorted(expected_names - actual_names)
        extra = sorted(actual_names - expected_names)
        raise SystemExit(
            f"KMI .ko mismatch in {args.ko_dir}: missing={missing}, unexpected={extra}"
        )

    if not args.sync_bin.is_file():
        raise SystemExit(f"missing tosya-sync binary: {args.sync_bin}")
    sync_bytes = args.sync_bin.read_bytes()
    if not sync_bytes.startswith(b"\x7fELF"):
        raise SystemExit(f"not an ELF binary: {args.sync_bin}")

    prop_bytes = stamp_module_prop(
        read_lf(args.module_dir / "module.prop"), version_name, version_code
    )

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    scripts = [
        "customize.sh",
        "cleanup.sh",
        "uninstall.sh",
        "first-install.sh",
        "load.sh",
        "post-fs-data.sh",
        "late-load.sh",
        "emulated-soft-reboot.sh",
        "boot-completed.sh",
        "service.sh",
        "start-sync.sh",
        "action.sh",
    ]
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        add_bytes(zf, "module.prop", prop_bytes, 0o644)
        icon_path = args.module_dir / "icon.png"
        if icon_path.is_file():
            add_bytes(zf, "icon.png", icon_path.read_bytes(), 0o644)
        for name in scripts:
            add_bytes(zf, name, read_lf(args.module_dir / name), 0o755)
        add_bytes(zf, "bin/tosya-sync", sync_bytes, 0o755)
        if args.uidbench.is_file():
            ub = args.uidbench.read_bytes()
            if ub.startswith(b"\x7fELF"):
                add_bytes(zf, "bin/uidbench", ub, 0o755)
        for ko in kos:
            add_bytes(zf, f"ko/{ko.name}", ko.read_bytes(), 0o644)

    print(
        f"Packaged {out_zip} ({out_zip.stat().st_size} bytes, {len(kos)} KMIs, "
        f"{version_name} / {version_code})"
    )


if __name__ == "__main__":
    main()
