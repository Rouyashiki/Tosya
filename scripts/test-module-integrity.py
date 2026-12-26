#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Host integration tests for checked Tosya module ZIP extraction (dash + BusyBox ash)."""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile


REPO = Path(__file__).resolve().parents[1]
VIOLA_MARKER = "TEST_VIOLA_REACHED"
LATE_MARKER = "TEST_INSTALLER_PAST_VIOLA"
ENV_MARKER = "TEST_VIOLA_ENV_CLEAN"
BAD_VERIFIER_MARKER = "TEST_CORRUPTED_VERIFIER_EXECUTED"

INSTALLER_ENV = r"""
uname() {
  if [ "${1:-}" = "-m" ]; then
    printf 'aarch64\n'
  else
    printf '6.12.23-android16-6-g123456\n'
  fi
}
ui_print() { printf '%s\n' "$*"; }
abort() { printf '%s\n' "$*" >&2; exit 1; }
set_perm_recursive() {
  [ "$1" = "$MODPATH" ] || abort "Unexpected host permission target"
  find "$1" -type d -exec chmod "$4" '{}' ';' || exit 2
  find "$1" -type f -exec chmod "$5" '{}' ';' || exit 2
}
set_perm() {
  case "$1" in
    "$MODPATH"/*) chmod "$4" "$1" ;;
    *) abort "Unexpected host permission target" ;;
  esac
}
. "$1"
"""


class ModuleIntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("run with Linux/WSL Python, BusyBox and dash")
        cls.busybox = shutil.which("busybox")
        cls.dash = shutil.which("dash")
        if not cls.busybox or not cls.dash:
            raise RuntimeError(
                "these integration tests require both busybox and dash"
            )
        for relative in ("module/verify.sh", "scripts/module_checksums.py"):
            if not (REPO / relative).is_file():
                raise RuntimeError(
                    f"required production file is missing: {relative}"
                )

        cls.temporary = tempfile.TemporaryDirectory(
            prefix="tosya-module-integrity-"
        )
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        cls.stage = cls.root / "package"
        shutil.copytree(
            REPO / "module",
            cls.stage,
            ignore=shutil.ignore_patterns("LICENSE*"),
        )
        env_bin = shutil.which("env")
        if not env_bin:
            raise RuntimeError("env utility not found")
        for path in cls.stage.rglob("*.sh"):
            path.write_bytes(
                path.read_bytes()
                .replace(b"\r\n", b"\n")
                .replace(b"/system/bin/env", os.fsencode(env_bin))
            )

        # Guard post-Viola actions so a broken abort never touches /data/adb.
        customize = cls.stage / "customize.sh"
        customize_text = customize.read_text(encoding="utf-8")
        anchor = 'abort "! Tosya core verification failed"\n'
        if anchor not in customize_text:
            raise RuntimeError("missing Viola verification gate in customize.sh")
        customize.write_text(
            customize_text.replace(
                anchor,
                anchor + f"printf '%s\\n' '{LATE_MARKER}'\nexit 74\n",
                1,
            ),
            encoding="utf-8",
        )

        payloads = {
            "bin/viola": (
                "#!/bin/sh\n"
                '[ -z "${LD_PRELOAD+x}${LD_LIBRARY_PATH+x}${UNTRUSTED_FIXTURE+x}" ] || exit 75\n'
                f"printf '%s\\n' '{ENV_MARKER}' '{VIOLA_MARKER}'\nexit 73\n"
            ).encode(),
            "bin/tosya-sync": b"host fixture, never execute tosya-sync\n",
            "ko/android16-6.12_arm64_tosya.ko": b"kernel fixture\x00\x01\xff",
            "viola.manifest": b"manifest fixture\n",
            "viola.sig": b"detached signature fixture\n",
            "viola.pgp": b"public key fixture\n",
        }
        for relative, data in payloads.items():
            path = cls.stage / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        cls.original = {
            path.relative_to(cls.stage).as_posix(): path.read_bytes()
            for path in cls.stage.rglob("*")
            if path.is_file()
        }
        generated = subprocess.run(
            [
                sys.executable,
                str(REPO / "scripts/module_checksums.py"),
                str(cls.stage),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if generated.returncode:
            raise RuntimeError(
                f"checksum generation failed:\n{generated.stdout}{generated.stderr}"
            )
        cls.entries = {
            path.relative_to(cls.stage).as_posix(): path.read_bytes()
            for path in cls.stage.rglob("*")
            if path.is_file()
        }
        cls.good_zip = cls.archive(cls.entries)

        cls.applets = cls.root / "busybox-applets"
        cls.applets.mkdir()
        names = subprocess.check_output(
            [cls.busybox, "--list"], text=True
        ).splitlines()
        for name in names:
            (cls.applets / name).symlink_to(cls.busybox)
        cls.test_path = str(cls.applets) + os.pathsep + os.defpath
        for name in ("unzip", "sha256sum"):
            resolved = shutil.which(name, path=cls.test_path)
            if not resolved or not os.path.samefile(resolved, cls.busybox):
                raise RuntimeError(f"test must use the BusyBox {name} applet")
        cls.shells = (
            ("dash", (cls.dash,)),
            ("busybox-ash", (cls.busybox, "ash")),
        )

    @staticmethod
    def archive(entries: dict[str, bytes]) -> bytes:
        result = io.BytesIO()
        with zipfile.ZipFile(
            result, "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            for name, data in sorted(entries.items()):
                archive.writestr(name, data)
        return result.getvalue()

    def archive_with_symlink(self, name: str, target: str) -> bytes:
        result = io.BytesIO()
        with zipfile.ZipFile(
            result, "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            for entry_name, data in sorted(self.entries.items()):
                if entry_name != name:
                    archive.writestr(entry_name, data)
                    continue
                info = zipfile.ZipInfo(entry_name)
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(info, target.encode())
        return result.getvalue()

    def run_hook(self, shell: tuple[str, ...], archive: bytes):
        attempt = tempfile.TemporaryDirectory(
            prefix="installer with spaces ", dir=self.root
        )
        self.addCleanup(attempt.cleanup)
        root = Path(attempt.name)
        modpath = root / "installed module"
        temporary = root / "installer temporary"
        modpath.mkdir()
        temporary.mkdir()
        zip_path = root / "module with spaces.zip"
        zip_path.write_bytes(archive)
        environment = {
            "PATH": self.test_path,
            "TMPDIR": str(temporary),
            "MODPATH": str(modpath),
            "ZIPFILE": str(zip_path),
            "BOOTMODE": "true",
            "KSU": "true",
            "LANG": "C",
            "LC_ALL": "C",
            "LD_LIBRARY_PATH": str(root / "untrusted-libraries"),
            "UNTRUSTED_FIXTURE": "must-not-reach-viola",
        }
        result = subprocess.run(
            [
                *shell,
                "-c",
                INSTALLER_ENV,
                "integrity-fixture",
                str(self.stage / "customize.sh"),
            ],
            env=environment,
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        output = result.stdout + result.stderr
        self.assertNotIn(LATE_MARKER, output, output)
        self.assertNotIn(BAD_VERIFIER_MARKER, output, output)
        return result, output, modpath, temporary

    def assert_rejected(self, archive: bytes, label: str) -> None:
        for shell_name, shell in self.shells:
            with self.subTest(case=label, shell=shell_name):
                result, output, _, _ = self.run_hook(shell, archive)
                self.assertEqual(result.returncode, 1, output)
                self.assertNotIn(VIOLA_MARKER, output, output)
                self.assertRegex(
                    output.lower(), r"download(?:ing)?[^\n]*again", output
                )

    def changed_archive(self, replacements=None, missing=()) -> bytes:
        entries = dict(self.entries)
        entries.update(replacements or {})
        for name in missing:
            entries.pop(name)
        return self.archive(entries)

    def test_generated_inventory_covers_every_input_file(self) -> None:
        inventory = self.entries["files.list"].decode().splitlines()
        self.assertEqual(
            len(inventory), len(set(inventory)), "duplicate inventory entry"
        )
        self.assertEqual(set(inventory), set(self.original))
        for name in [*inventory, "files.list"]:
            with self.subTest(file=name):
                expected = hashlib.sha256(self.entries[name]).hexdigest()
                self.assertEqual(
                    self.entries[name + ".sha256"].decode().strip(), expected
                )

    def test_complete_zip_reaches_only_the_stub_verifier(self) -> None:
        for shell_name, shell in self.shells:
            with self.subTest(shell=shell_name):
                result, output, modpath, _ = self.run_hook(shell, self.good_zip)
                self.assertEqual(result.returncode, 1, output)
                self.assertEqual(output.count(VIOLA_MARKER), 1, output)
                self.assertIn(ENV_MARKER, output)
                self.assertIn("Package integrity verified", output)
                self.assertLess(
                    output.index("Package integrity verified"),
                    output.index(VIOLA_MARKER),
                )
                self.assertIn("core verification failed", output)
                expected = set(self.original) - {"customize.sh", "verify.sh"}
                actual = {
                    p.relative_to(modpath).as_posix()
                    for p in modpath.rglob("*")
                    if p.is_file()
                }
                self.assertEqual(
                    actual,
                    expected,
                    "metadata or unchecked files leaked into MODPATH",
                )
                for name in expected:
                    self.assertEqual(
                        (modpath / name).read_bytes(),
                        self.original[name],
                        name,
                    )

    def test_corrupted_payloads_stop_before_viola(self) -> None:
        for name in (
            "bin/viola",
            "bin/tosya-sync",
            "ko/android16-6.12_arm64_tosya.ko",
            "action.sh",
            "load.sh",
            "module.prop",
            "customize.sh",
            "viola.manifest",
            "viola.sig",
        ):
            self.assert_rejected(
                self.changed_archive(
                    {name: self.entries[name] + b"\n# corrupted\n"}
                ),
                name,
            )

    def test_missing_payload_and_checksum_variants(self) -> None:
        self.assert_rejected(
            self.changed_archive(missing=("action.sh",)), "missing payload"
        )
        self.assert_rejected(
            self.changed_archive(missing=("bin/tosya-sync.sha256",)),
            "missing checksum",
        )
        self.assert_rejected(
            self.changed_archive(missing=("action.sh", "action.sh.sha256")),
            "missing payload and checksum",
        )

    def test_symlinked_checksums_and_bootstrap_verifier_are_rejected(self) -> None:
        target = self.root / "external-checksum"
        for name in ("files.list", "bin/viola", "action.sh"):
            target.write_bytes(self.entries[name + ".sha256"])
            archive = self.archive_with_symlink(name + ".sha256", str(target))
            self.assert_rejected(archive, "symlinked checksum " + name)
        for name in ("verify.sh", "verify.sh.sha256"):
            self.assert_rejected(
                self.archive_with_symlink(name, "customize.sh"),
                "symlinked bootstrap " + name,
            )

    def test_corrupted_or_missing_bootstrap_and_inventory(self) -> None:
        damaged = (
            f"printf '%s\\n' '{BAD_VERIFIER_MARKER}'\n".encode()
            + self.entries["verify.sh"]
        )
        self.assert_rejected(
            self.changed_archive({"verify.sh": damaged}),
            "corrupt bootstrap verifier",
        )
        for name in ("verify.sh", "verify.sh.sha256", "files.list", "files.list.sha256"):
            self.assert_rejected(
                self.changed_archive(missing=(name,)), "missing " + name
            )
        self.assert_rejected(
            self.changed_archive(
                {"files.list": self.entries["files.list"] + b"extra.sh\n"}
            ),
            "corrupt inventory",
        )
        for name in ("verify.sh.sha256", "action.sh.sha256"):
            for value in (b"0" * 63, b"g" * 64):
                self.assert_rejected(
                    self.changed_archive({name: value}), "malformed " + name
                )
        self.assert_rejected(
            self.good_zip[: len(self.good_zip) // 2], "truncated ZIP"
        )

    def test_unlisted_extra_or_duplicate_zip_entries_are_rejected(self) -> None:
        self.assert_rejected(
            self.changed_archive({"repack_ad.txt": b"repacker spam\n"}),
            "unlisted extra ZIP entry",
        )
        dup_list = self.entries["files.list"] + b"action.sh\n"
        dup_list_hash = hashlib.sha256(dup_list).hexdigest().encode("ascii")
        self.assert_rejected(
            self.changed_archive(
                {
                    "files.list": dup_list,
                    "files.list.sha256": dup_list_hash,
                }
            ),
            "duplicate files.list entry",
        )
        dup_buf = io.BytesIO(self.good_zip)
        with zipfile.ZipFile(
            dup_buf, "a", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            archive.writestr("action.sh", self.entries["action.sh"])
        self.assert_rejected(
            dup_buf.getvalue(), "duplicate central-directory ZIP entry"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
