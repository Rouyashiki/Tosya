#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Assemble, Viola-sign, and SHA-256-checksum a flashable module ZIP for Tosya."""

import argparse
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
FULL_VERSION_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+-[0-9]+(?:-dev)?$")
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
MODULE_SCRIPTS = (
    "customize.sh",
    "verify.sh",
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
)
EXECUTABLE_PATHS = set(MODULE_SCRIPTS) | {
    "bin/viola",
    "bin/tosya-sync",
}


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
            base = re.sub(r"-[0-9]+(?:-dev)?$", "", m.group(1).strip())
            if SEMVER_TAG_RE.fullmatch(base):
                return base

    raise SystemExit(
        "cannot determine base semantic tag vX.X.X from git tags or module.prop"
    )


def compute_version(
    root: pathlib.Path,
    module_dir: pathlib.Path,
    version_override: str | None,
    code_override: int | None,
    profile_name: str = "official",
) -> tuple[str, int]:
    cleaned_version = (
        version_override.strip() if version_override is not None else None
    )
    if code_override is not None:
        version_code = code_override
    elif cleaned_version is not None and FULL_VERSION_RE.fullmatch(
        cleaned_version
    ):
        trimmed = cleaned_version.removesuffix("-dev")
        version_code = int(trimmed.rsplit("-", 1)[1])
    else:
        try:
            count_str = git_output(root, "rev-list", "--count", "HEAD")
            version_code = int(count_str) + 10000
        except (
            subprocess.CalledProcessError,
            FileNotFoundError,
            ValueError,
        ) as exc:
            raise SystemExit(
                f"failed to compute git commit count: {exc}"
            ) from exc

    if cleaned_version is None:
        base_tag = find_latest_tag(root, module_dir)
        version_name = f"{base_tag}-{version_code}"
        if profile_name == "dev":
            version_name += "-dev"
    else:
        version_name = cleaned_version

    if not FULL_VERSION_RE.fullmatch(version_name):
        raise SystemExit(
            f"invalid module version '{version_name}' (expected vX.X.X-YYYYY)"
        )
    if version_code < 10000:
        raise SystemExit(
            f"invalid versionCode {version_code} (expected >= 10000)"
        )
    expected_suffix = (
        f"-{version_code}-dev" if profile_name == "dev" else f"-{version_code}"
    )
    if not version_name.endswith(expected_suffix):
        raise SystemExit(
            f"version '{version_name}' does not match versionCode {version_code} ({profile_name})"
        )
    return version_name, version_code


def stamp_module_prop(
    raw: bytes, version_name: str, version_code: int, profile_name: str
) -> bytes:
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
    module_name = "Tosya (Development)" if profile_name == "dev" else "Tosya"
    text, name_n = re.subn(
        r"^name=.*$", f"name={module_name}", text, flags=re.MULTILINE
    )
    if ver_n != 1 or code_n != 1 or name_n != 1:
        raise SystemExit(
            "module.prop must contain exactly one name=, version= and versionCode="
        )
    return text.encode("utf-8")


def build_host_verifier(
    root: pathlib.Path, context_dir: pathlib.Path, out_dir: pathlib.Path
) -> pathlib.Path:
    exe_suffix = ".exe" if os.name == "nt" else ""
    output = out_dir / f"viola-host{exe_suffix}"
    compiler = (
        os.environ.get("VIOLA_HOST_CC")
        or os.environ.get("HOST_CC")
        or shutil.which("clang")
        or shutil.which("cc")
        or shutil.which("gcc")
    )
    if not compiler:
        raise SystemExit(
            "missing host C compiler for viola-host (set VIOLA_HOST_CC or install clang/cc)"
        )
    shared = root / "shared/viola"
    cmd = [
        compiler,
        "-std=c11",
        "-O2",
        f"-I{shared}",
        f"-I{shared / 'vendor/libecc/include'}",
        f"-I{context_dir}",
        str(root / "src/tools/viola/host_verify.c"),
        str(shared / "viola.c"),
        str(shared / "viola_libecc.c"),
        "-o",
        str(output),
    ]
    subprocess.run(cmd, check=True)
    return output


def main() -> None:
    root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ko-dir", type=pathlib.Path, default=root / "build/ko")
    ap.add_argument(
        "--viola-bin", type=pathlib.Path, default=root / "build/dist/viola"
    )
    ap.add_argument(
        "--viola-context", type=pathlib.Path, default=root / "build/viola"
    )
    ap.add_argument("--verifier", type=pathlib.Path, default=None)
    ap.add_argument(
        "--sync-bin", type=pathlib.Path, default=root / "build/dist/tosya-sync"
    )
    ap.add_argument("--module-dir", type=pathlib.Path, default=root / "module")
    ap.add_argument("--out-dir", type=pathlib.Path, default=root / "build/dist")
    ap.add_argument("--out", type=pathlib.Path, default=None)
    ap.add_argument("--version", default=None)
    ap.add_argument("--version-code", type=int, default=None)
    ap.add_argument("--profile", choices=("official", "dev"), default=None)
    ap.add_argument("--allow-partial-kmi", action="store_true")
    ap.add_argument("--gpg", default=None)
    ap.add_argument("--homedir", default=None)
    ap.add_argument("--print-version", action="store_true")
    args = ap.parse_args()

    profile_name = args.profile or "official"
    context_file = args.viola_context / "context.json"
    context = None
    if context_file.is_file():
        context = json.loads(context_file.read_text(encoding="utf-8"))
        if args.profile is None:
            profile_name = context["profile_name"]

    version_name, version_code = compute_version(
        root, args.module_dir, args.version, args.version_code, profile_name
    )
    if args.print_version:
        print(f"VERSION_NAME={version_name}")
        print(f"VERSION_CODE={version_code}")
        return

    if context is None:
        raise SystemExit(
            f"missing Viola build context: {context_file} (run scripts/viola.py prepare first)"
        )
    if (
        context["version_code"] != version_code
        or context["version_name"] != version_name
        or context["profile_name"] != profile_name
    ):
        raise SystemExit(
            "Viola build context version/profile does not match packaging inputs"
        )

    kos = sorted(args.ko_dir.glob("*_arm64_tosya.ko"))
    expected_names = {f"{kmi}_arm64_tosya.ko" for kmi in EXPECTED_KMIS}
    actual_names = {ko.name for ko in kos}
    if args.allow_partial_kmi:
        extra = sorted(actual_names - expected_names)
        if not kos or extra:
            raise SystemExit(
                f"invalid partial KMI .ko set in {args.ko_dir}: found={sorted(actual_names)}, unexpected={extra}"
            )
    elif actual_names != expected_names:
        missing = sorted(expected_names - actual_names)
        extra = sorted(actual_names - expected_names)
        raise SystemExit(
            f"KMI .ko mismatch in {args.ko_dir}: missing={missing}, unexpected={extra}"
        )

    subprocess.run(
        [
            sys.executable,
            str(root / "scripts/check-scs.py"),
            *(str(ko) for ko in kos),
        ],
        check=True,
    )

    for label, binary in (
        ("viola", args.viola_bin),
        ("tosya-sync", args.sync_bin),
    ):
        if not binary.is_file():
            raise SystemExit(f"missing {label} binary: {binary}")
        if not binary.read_bytes().startswith(b"\x7fELF"):
            raise SystemExit(f"not an ELF binary ({label}): {binary}")

    icon_path = args.module_dir / "icon.png"
    if not icon_path.is_file():
        raise SystemExit(f"missing module icon: {icon_path}")

    prop_bytes = stamp_module_prop(
        read_lf(args.module_dir / "module.prop"),
        version_name,
        version_code,
        profile_name,
    )

    kmi_tag = (
        kos[0].name.removesuffix("_arm64_tosya.ko")
        if args.allow_partial_kmi and len(kos) == 1
        else "all-kmi"
    )
    out_zip = args.out or (
        args.out_dir / f"Tosya-{version_name}-{kmi_tag}-arm64.zip"
    )
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="tosya-pack-") as tmp:
        stage = pathlib.Path(tmp) / "package"
        (stage / "bin").mkdir(parents=True)
        (stage / "ko").mkdir(parents=True)

        (stage / "module.prop").write_bytes(prop_bytes)
        (stage / "icon.png").write_bytes(icon_path.read_bytes())
        for name in MODULE_SCRIPTS:
            src_script = args.module_dir / name
            if not src_script.is_file():
                raise SystemExit(f"missing module script: {src_script}")
            (stage / name).write_bytes(read_lf(src_script))

        (stage / "bin/viola").write_bytes(args.viola_bin.read_bytes())
        (stage / "bin/tosya-sync").write_bytes(args.sync_bin.read_bytes())
        for ko in kos:
            (stage / "ko" / ko.name).write_bytes(ko.read_bytes())

        verifier = args.verifier
        if verifier is None or not verifier.is_file():
            verifier_dir = pathlib.Path(tmp) / "host"
            verifier_dir.mkdir(parents=True, exist_ok=True)
            verifier = build_host_verifier(root, args.viola_context, verifier_dir)

        sign_cmd = [
            sys.executable,
            str(root / "scripts/viola.py"),
            "sign",
            "--context",
            str(args.viola_context),
            "--module-dir",
            str(stage),
            "--verifier",
            str(verifier),
        ]
        if args.gpg:
            sign_cmd += ["--gpg", args.gpg]
        if args.homedir:
            sign_cmd += ["--homedir", args.homedir]
        subprocess.run(sign_cmd, check=True)

        subprocess.run(
            [
                sys.executable,
                str(root / "scripts/module_checksums.py"),
                str(stage),
            ],
            check=True,
        )

        staged_files = sorted(
            path.relative_to(stage).as_posix()
            for path in stage.rglob("*")
            if path.is_file()
        )
        with zipfile.ZipFile(
            out_zip, "w", compression=zipfile.ZIP_DEFLATED
        ) as zf:
            for rel in staged_files:
                mode = 0o755 if rel in EXECUTABLE_PATHS else 0o644
                add_bytes(zf, rel, (stage / rel).read_bytes(), mode)

    print(
        f"Packaged {out_zip} ({out_zip.stat().st_size} bytes, {len(kos)} KMIs, "
        f"{version_name} / {version_code})"
    )


if __name__ == "__main__":
    main()
