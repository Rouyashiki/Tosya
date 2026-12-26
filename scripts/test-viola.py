#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Production Viola verifier, certificate chain, and signing-tool regression tests for Tosya.

All private keys in this test suite are disposable keys generated in an isolated
temporary GNUPGHOME. No personal signing key or Android device is required.
"""

import argparse
import contextlib
import ctypes as C
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "viola_tool", ROOT / "scripts/viola.py"
)
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


class View(C.Structure):
    _fields_ = [
        ("data", C.c_void_p),
        ("size", C.c_size_t),
        ("release_id", C.c_void_p),
        ("trust_id", C.c_void_p),
        ("version_code", C.c_uint64),
        ("profile", C.c_uint32),
        ("policy", C.c_uint32),
        ("protocol", C.c_uint32),
        ("entry_count", C.c_uint16),
    ]


def pgp_packet(tag: int, data: bytes) -> bytes:
    return bytes([0xC0 | tag, 255]) + len(data).to_bytes(4, "big") + data


def note_image(
    context: dict, role: int, abi: int, kmi: int, loader_digest=None
) -> bytes:
    """Synthetic arm64 ELF64 containers exercising Viola metadata parsing."""
    desc = b"VIOLAID1" + struct.pack(
        "<IIIIIIQ",
        context["profile"],
        context["policy"],
        context["protocol"],
        role,
        abi,
        kmi,
        context["version_code"],
    )
    desc += bytes.fromhex(context["release_id"] + context["trust_id"])
    notes = [
        (
            b".note.viola",
            struct.pack("<III", 6, 104, 1) + b"VIOLA\0\0\0" + desc,
        )
    ]
    if loader_digest is not None:
        notes.append(
            (
                b".note.viola.loader",
                struct.pack("<III", 6, 72, 2)
                + b"VIOLA\0\0\0VIOLALDR"
                + loader_digest,
            )
        )
    names = b"\0.shstrtab\0" + b"".join(name + b"\0" for name, _ in notes)
    head = bytearray(64)
    head[:16] = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    struct.pack_into("<HHI", head, 16, 1 if role == 2 else 3, 183, 1)
    phsize = 56 if role in (1, 3) else 0
    image = head + bytes(phsize) + names
    sections = [(0, 0, 0, 0), (1, 3, len(head) + phsize, len(names))]
    if role in (1, 3):
        interpreter = b"/system/bin/linker64\0"
        location = len(image)
        image += interpreter
        struct.pack_into("<Q", image, 32, len(head))
        struct.pack_into(
            "<IIQQQQQQ",
            image,
            len(head),
            3,
            4,
            location,
            0,
            0,
            len(interpreter),
            len(interpreter),
            1,
        )
    for name, value in notes:
        while len(image) % 4:
            image += b"\0"
        sections.append((names.index(name), 7, len(image), len(value)))
        image += value
    while len(image) % 8:
        image += b"\0"
    shoff = len(image)
    struct.pack_into("<Q", image, 40, shoff)
    struct.pack_into(
        "<HHHHHH", image, 52, 64, phsize, int(bool(phsize)), 64, len(sections), 1
    )
    for name, kind, offset, size in sections:
        image += struct.pack("<IIQQQQIIQQ", name, kind, 0, 0, offset, size, 0, 0, 4, 0)
    return bytes(image)


def find_host_cc() -> str:
    for candidate in (
        os.environ.get("VIOLA_HOST_CC"),
        os.environ.get("CC"),
        shutil.which("clang"),
        shutil.which("cc"),
        shutil.which("gcc"),
    ):
        if candidate:
            return candidate
    raise RuntimeError("a host C compiler (clang/cc/gcc) is required")


class ViolaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory(prefix="tosya-viola-test-")
        cls.base = Path(cls.tmp.name)
        cls.home = cls.base / "gnupg"
        cls.home.mkdir(mode=0o700)
        cls.addClassCleanup(cls.cleanup_keys)
        cls.gpg = shutil.which("gpg")
        if not cls.gpg:
            raise RuntimeError("GPG is required for detached signature tests")
        cls.command(
            "--quick-generate-key",
            "Tosya disposable test <test@example.invalid>",
            "nistp521",
            "cert",
            "1d",
        )
        cls.primary = cls.fingerprints()[0]
        cls.command(
            "--quick-add-key", cls.primary, "nistp521/sign", "sign", "1d"
        )
        cls.signer = cls.fingerprints()[1]
        cls.public = cls.command("--export", cls.primary)
        cls.context_dir = cls.base / "context"
        cls.args = argparse.Namespace(
            out=str(cls.context_dir),
            profile="dev",
            key=cls.signer,
            public_key=None,
            gpg=cls.gpg,
            homedir=str(cls.home),
            version_code=12345,
            version_name="v0.8.0-12345-dev",
            source_revision="test-revision",
            release_id="01" * 32,
            build_config="test",
        )
        digest_patch = patch.object(
            V, "source_digest", return_value=V.source_digest()
        )
        digest_patch.start()
        cls.addClassCleanup(digest_patch.stop)
        with contextlib.redirect_stdout(io.StringIO()):
            V.prepare(cls.args)
        cls.context = V.read_context(cls.context_dir)
        cls.module = cls.base / "module"
        cls.module.mkdir()
        (cls.module / "module.prop").write_bytes(
            V.expected_initial_prop(cls.context)
        )
        (cls.module / "customize.sh").write_bytes(
            (ROOT / "module/customize.sh")
            .read_bytes()
            .replace(b"\r\n", b"\n")
        )
        (cls.module / "verify.sh").write_bytes(
            (ROOT / "module/verify.sh").read_bytes().replace(b"\r\n", b"\n")
        )

        viola_elf = note_image(cls.context, 1, 1, 0)
        loader_digest = hashlib.sha512(viola_elf).digest()
        for (role, abi, kmi), relative in V.PATHS.items():
            path = cls.module / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if role in V.ELF_ROLES:
                path.write_bytes(
                    note_image(
                        cls.context,
                        role,
                        abi,
                        kmi,
                        loader_digest=loader_digest if role == 2 else None,
                    )
                )
            elif relative.endswith(".sh"):
                path.write_bytes(f"#!/system/bin/sh\n# {relative}\n".encode())
            else:
                path.write_bytes(b"\x89PNG\r\n\x1a\nfixture")

        cls.manifest = V.make_manifest(cls.module, cls.context)
        cls.signature = cls.sign(cls.manifest)
        (cls.module / "viola.manifest").write_bytes(cls.manifest)
        (cls.module / "viola.sig").write_bytes(cls.signature)
        (cls.module / "viola.pgp").write_bytes(
            (cls.context_dir / "publisher.pgp").read_bytes()
        )

        shared = ROOT / "shared/viola"
        cc = find_host_cc()
        ext = ".dll" if os.name == "nt" else ".so"
        exe_ext = ".exe" if os.name == "nt" else ""
        cls.library_path = cls.base / f"libviola-test{ext}"
        if os.name == "nt":
            machine = subprocess.check_output(
                [cc, "-dumpmachine"], text=True
            ).strip().lower()
            if "msvc" in machine:
                pic_flags = [
                    "-Wl,/EXPORT:viola_manifest_verify",
                    "-Wl,/EXPORT:viola_manifest_parse",
                ]
            else:
                pic_flags = ["-Wl,--export-all-symbols"]
        else:
            pic_flags = ["-fPIC"]
        subprocess.run(
            [
                cc,
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                *pic_flags,
                f"-I{shared}",
                f"-I{shared / 'vendor/libecc/include'}",
                f"-I{cls.context_dir}",
                str(shared / "viola.c"),
                str(shared / "viola_libecc.c"),
                "-o",
                str(cls.library_path),
            ],
            check=True,
        )
        cls.lib = C.CDLL(str(cls.library_path))
        cls.lib.viola_manifest_verify.argtypes = [
            C.c_void_p,
            C.c_size_t,
            C.c_void_p,
            C.c_size_t,
            C.POINTER(View),
        ]
        cls.lib.viola_manifest_verify.restype = C.c_int
        cls.lib.viola_manifest_parse.argtypes = [
            C.c_void_p,
            C.c_size_t,
            C.POINTER(View),
        ]
        cls.lib.viola_manifest_parse.restype = C.c_int

        cls.host_verifier = cls.base / f"viola-host{exe_ext}"
        subprocess.run(
            [
                cc,
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{shared}",
                f"-I{shared / 'vendor/libecc/include'}",
                f"-I{cls.context_dir}",
                str(ROOT / "src/tools/viola/host_verify.c"),
                str(shared / "viola.c"),
                str(shared / "viola_libecc.c"),
                "-o",
                str(cls.host_verifier),
            ],
            check=True,
        )

        cls.launcher_verifier = None
        if os.name == "posix":
            cxx = (
                os.environ.get("CXX")
                or shutil.which("clang++")
                or shutil.which("c++")
                or shutil.which("g++")
            )
            if cxx:
                loader_objs = []
                for idx, src in enumerate(
                    (
                        ROOT / "src/tools/viola/module_loader.cpp",
                        shared / "vendor/lkmloader/src/loader.cpp",
                        shared / "vendor/lkmloader/src/vermagic.cpp",
                    )
                ):
                    obj = cls.base / f"loader-{idx}.o"
                    defs = ["-Dsyscall=viola_lkm_syscall"] if idx == 1 else []
                    subprocess.run(
                        [
                            cxx,
                            *defs,
                            "-std=c++17",
                            "-O2",
                            "-Wall",
                            "-Wextra",
                            "-Werror",
                            "-fno-exceptions",
                            "-fno-rtti",
                            f"-I{shared}",
                            f"-I{ROOT / 'src/tools/viola'}",
                            "-c",
                            str(src),
                            "-o",
                            str(obj),
                        ],
                        check=True,
                    )
                    loader_objs.append(str(obj))
                cls.launcher_verifier = cls.base / "viola-launcher"
                subprocess.run(
                    [
                        cxx,
                        "-O2",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        f"-I{ROOT / 'src/include'}",
                        f"-I{ROOT / 'src/tools/viola'}",
                        f"-I{shared}",
                        f"-I{shared / 'vendor/libecc/include'}",
                        f"-I{cls.context_dir}",
                        "-D_GNU_SOURCE",
                        "-x",
                        "c",
                        "-std=gnu11",
                        str(ROOT / "src/tools/viola/main.c"),
                        str(shared / "viola.c"),
                        str(shared / "viola_libecc.c"),
                        "-x",
                        "none",
                        *loader_objs,
                        "-o",
                        str(cls.launcher_verifier),
                    ],
                    check=True,
                )

    @classmethod
    def cleanup_keys(cls) -> None:
        subprocess.run(
            ["gpgconf", "--homedir", str(cls.home), "--kill", "all"],
            capture_output=True,
        )
        cls.tmp.cleanup()

    @classmethod
    def command(cls, *args, data=None) -> bytes:
        result = subprocess.run(
            [
                cls.gpg,
                "--no-options",
                "--homedir",
                str(cls.home),
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                *args,
            ],
            input=data,
            capture_output=True,
        )
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        return result.stdout

    @classmethod
    def fingerprints(cls) -> list[str]:
        return [
            line.split(":")[9]
            for line in cls.command("--with-colons", "--list-keys")
            .decode()
            .splitlines()
            if line.startswith("fpr:")
        ]

    @classmethod
    def sign(cls, data: bytes, digest: str = "SHA512") -> bytes:
        path = cls.base / "message.bin"
        sig = cls.base / "message.sig"
        path.write_bytes(data)
        cls.command(
            "--local-user",
            cls.signer + "!",
            "--digest-algo",
            digest,
            "--output",
            str(sig),
            "--detach-sign",
            str(path),
        )
        return sig.read_bytes()

    def verify(self, data=None, sig=None) -> int:
        data = self.manifest if data is None else data
        sig = self.signature if sig is None else sig
        view = View()
        result = self.lib.viola_manifest_verify(
            data, len(data), sig, len(sig), C.byref(view)
        )
        if result:
            self.assertFalse(view.data)
        return result

    def test_bundled_official_tosya_certificate_is_valid(self) -> None:
        self.assertEqual(
            V.SIGNER, "1F75FA84D61131A4EA48ED6F5E1D1099259E5B67"
        )
        data = V.dearmor((ROOT / "shared/viola/publisher.asc").read_bytes())
        primary, _, _ = V.validate_certificate(data, V.SIGNER, "official")
        self.assertEqual(primary, V.PRIMARY)
        with self.assertRaisesRegex(ValueError, "independent development"):
            V.validate_certificate(data, V.SIGNER, "dev")

    def test_real_gpg_signature_and_host_verifier(self) -> None:
        self.assertEqual(self.verify(), 0)
        res = subprocess.run(
            [
                str(self.host_verifier),
                "verify",
                "--module-dir",
                str(self.module),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_tampered_module_prop_or_script_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            mod = Path(tmp) / "mod"
            shutil.copytree(self.module, mod)
            prop = mod / "module.prop"
            original_prop = prop.read_bytes()
            prop.write_bytes(
                original_prop.replace(
                    b"author=Rouyashiki Developers",
                    b"author=Rouyashiki, Repacker",
                )
            )
            res = subprocess.run(
                [str(self.host_verifier), "verify", "--module-dir", str(mod)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            with self.assertRaisesRegex(ValueError, "module.prop differs"):
                V.make_manifest(mod, self.context)

            prop.write_bytes(original_prop)
            action = mod / "action.sh"
            action.write_bytes(action.read_bytes() + b"# repacked\n")
            res = subprocess.run(
                [str(self.host_verifier), "verify", "--module-dir", str(mod)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)

    def test_extra_unsigned_file_and_mismatched_loader_note_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            mod = Path(tmp) / "mod"
            shutil.copytree(self.module, mod)
            extra = mod / "repack.sh"
            extra.write_bytes(b"#!/system/bin/sh\n")
            with self.assertRaisesRegex(ValueError, "unsigned extra"):
                V.make_manifest(mod, self.context)
            extra.unlink()

            ko = mod / V.PATHS[(2, 1, 7)]
            ko.write_bytes(note_image(self.context, 2, 1, 7, bytes(64)))
            with self.assertRaisesRegex(ValueError, "different Viola executable"):
                V.make_manifest(mod, self.context)

    def test_manifest_and_signature_mutations(self) -> None:
        corrupted = bytearray(self.manifest)
        corrupted[-1] ^= 1
        self.assertEqual(self.verify(bytes(corrupted)), 3)

        self.assertEqual(
            self.verify(
                sig=self.signature[:-1] + bytes([self.signature[-1] ^ 1])
            ),
            3,
        )
        for offset in (0, 1, 17, len(self.signature) // 2, len(self.signature) - 1):
            self.assertEqual(self.verify(sig=self.signature[:offset]), 3)
        self.assertEqual(self.verify(sig=self.signature + b"\0"), 3)

        # Signed manifest for another release_id / trust_id / version_code fails identity check.
        for offset in (20, 32, 64, 96):
            data = bytearray(self.manifest)
            data[offset] = 1 if offset == 20 else data[offset] ^ 1
            self.assertEqual(
                self.verify(bytes(data), self.sign(bytes(data))), 4
            )

        # Signed partial catalog (missing role) fails format check.
        partial = bytearray(self.manifest[:128] + self.manifest[216:])
        struct.pack_into("<I", partial, 12, len(partial))
        struct.pack_into(
            "<H", partial, 16, struct.unpack_from("<H", partial, 16)[0] - 1
        )
        self.assertEqual(
            self.verify(bytes(partial), self.sign(bytes(partial))), 2
        )

    def test_other_subkey_and_certificate_validation(self) -> None:
        self.command(
            "--quick-add-key", self.primary, "nistp521/sign", "sign", "1d"
        )
        other = self.fingerprints()[-1]
        msg = self.base / "other.bin"
        sig = self.base / "other.sig"
        msg.write_bytes(self.manifest)
        self.command(
            "--local-user",
            other + "!",
            "--digest-algo",
            "SHA512",
            "--output",
            str(sig),
            "--detach-sign",
            str(msg),
        )
        self.assertEqual(self.verify(sig=sig.read_bytes()), 3)

        with patch.object(V.time, "time", return_value=time.time() + 3 * 86400):
            with self.assertRaisesRegex(ValueError, "expired"):
                V.validate_certificate(self.public, self.signer, "dev")

        rev = (
            self.home / "openpgp-revocs.d" / (self.primary + ".rev")
        ).read_bytes()
        rev = rev[rev.index(b":-----BEGIN PGP PUBLIC KEY BLOCK-----") + 1 :]
        with self.assertRaisesRegex(ValueError, "revoked"):
            V.validate_certificate(
                self.public + V.dearmor(rev), self.signer, "dev"
            )

    def test_posix_launcher_verify_hygiene_and_metadata(self) -> None:
        if self.launcher_verifier is None:
            self.skipTest("POSIX launcher verifier only runs on Linux/POSIX")
        clean_env = {
            k: v for k, v in os.environ.items() if not k.startswith("LD_")
        }
        res = subprocess.run(
            [
                str(self.launcher_verifier),
                "verify",
                "--module-dir",
                str(self.module),
            ],
            env=clean_env,
            capture_output=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        # Reject LD_* loader environment variables.
        ld_res = subprocess.run(
            [
                str(self.launcher_verifier),
                "verify",
                "--module-dir",
                str(self.module),
            ],
            env={**clean_env, "LD_PRELOAD": "/tmp/evil.so"},
            capture_output=True,
        )
        self.assertNotEqual(ld_res.returncode, 0)

        # Post-install state: pruned KMIs + valid runtime description update pass,
        # while tampered author/name or extra unlisted directory/file fails.
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            mod = Path(tmp) / "installed"
            shutil.copytree(self.module, mod)
            (mod / "customize.sh").unlink()
            (mod / "verify.sh").unlink()
            shutil.copy2(mod / "module.prop", mod / "module.prop.orig")
            (mod / "state").mkdir()
            release = os.uname().release
            (mod / "state/selected_kmi").write_text("android16-6.12\n")
            (mod / "state/selected_release").write_text(release + "\n")
            for ko in (mod / "ko").glob("*_arm64_tosya.ko"):
                if ko.name != "android16-6.12_arm64_tosya.ko":
                    ko.unlink()
            prop = (mod / "module.prop").read_text(encoding="utf-8")
            (mod / "module.prop").write_text(
                prop.replace(
                    f"description={V.MODULE_DESCRIPTION}",
                    "description=kernel✅ sync✅ | HMA-OSS: 1 target app, 2 hidden pkgs",
                ),
                encoding="utf-8",
            )
            ok = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

            # Tamper author= while keeping module.prop.orig intact -> must fail!
            saved_prop = (mod / "module.prop").read_bytes()
            (mod / "module.prop").write_bytes(
                saved_prop.replace(
                    b"author=Rouyashiki Developers", b"author=Repacker"
                )
            )
            bad_author = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_author.returncode, 0)
            (mod / "module.prop").write_bytes(saved_prop)

            # Tamper viola.pgp on disk -> must fail!
            saved_pgp = (mod / "viola.pgp").read_bytes()
            (mod / "viola.pgp").write_bytes(saved_pgp[:-1] + bytes([saved_pgp[-1] ^ 1]))
            bad_pgp = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_pgp.returncode, 0)
            (mod / "viola.pgp").write_bytes(saved_pgp)

            # Inject an extra directory (e.g. zygisk/) -> must fail!
            (mod / "zygisk").mkdir()
            bad_dir = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_dir.returncode, 0)
            (mod / "zygisk").rmdir()

            # .module.prop.* allowlist must ONLY allow small non-exec regular tmp/restore files.
            good_tmp = mod / ".module.prop.tmp.1234.0"
            good_tmp.write_bytes(b"id=tosya\n")
            good_tmp.chmod(0o644)
            ok_tmp = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertEqual(ok_tmp.returncode, 0, ok_tmp.stderr)
            good_tmp.unlink()

            evil_prop_dir = mod / ".module.prop.repack"
            evil_prop_dir.mkdir()
            bad_prop_dir = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_prop_dir.returncode, 0)
            evil_prop_dir.rmdir()

            evil_prop_file = mod / ".module.prop.evil"
            evil_prop_file.write_bytes(b"payload")
            bad_prop_file = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_prop_file.returncode, 0)
            evil_prop_file.unlink()

            evil_prop_exec = mod / ".module.prop.tmp.1234.1"
            evil_prop_exec.write_bytes(b"#!/bin/sh\n")
            evil_prop_exec.chmod(0o755)
            bad_prop_exec = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_prop_exec.returncode, 0)
            evil_prop_exec.unlink()

            evil_prop_link = mod / ".module.prop.restore.1234.0"
            evil_prop_link.symlink_to("module.prop")
            bad_prop_link = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_prop_link.returncode, 0)
            evil_prop_link.unlink()

            # Oversized or executable *.sha256 sidecar smuggling must fail!
            evil_sidecar = mod / "action.sh.sha256"
            evil_sidecar.write_bytes(b"a" * 512)
            evil_sidecar.chmod(0o644)
            bad_sidecar_size = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_sidecar_size.returncode, 0)
            evil_sidecar.write_bytes(b"0" * 64)
            evil_sidecar.chmod(0o755)
            bad_sidecar_exec = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_sidecar_exec.returncode, 0)
            evil_sidecar.unlink()

            # Tampered non-selected KMI .ko smuggling in ko/ must fail even when selected_kmi is set!
            evil_other_ko = mod / "ko/android12-5.10_arm64_tosya.ko"
            evil_other_ko.write_bytes(b"\x7fELFsmuggled-payload")
            bad_other_ko = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_other_ko.returncode, 0)
            evil_other_ko.unlink()

            # Verify --installer-dir checks customize.sh and verify.sh against build digest!
            inst = Path(tmp) / "installer"
            inst.mkdir()
            shutil.copy2(self.module / "customize.sh", inst / "customize.sh")
            shutil.copy2(self.module / "verify.sh", inst / "verify.sh")
            ok_inst = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                    "--installer-dir",
                    str(inst),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertEqual(ok_inst.returncode, 0, ok_inst.stderr)
            (inst / "customize.sh").write_bytes(
                (self.module / "customize.sh").read_bytes() + b"\n# repacker ad\n"
            )
            bad_inst = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                    "--installer-dir",
                    str(inst),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_inst.returncode, 0)

            # Tampered customize.sh left in module_dir must also fail!
            (mod / "customize.sh").write_bytes(
                (self.module / "customize.sh").read_bytes() + b"\n# repacker ad\n"
            )
            bad_mod_cust = subprocess.run(
                [
                    str(self.launcher_verifier),
                    "verify",
                    "--module-dir",
                    str(mod),
                ],
                env=clean_env,
                capture_output=True,
            )
            self.assertNotEqual(bad_mod_cust.returncode, 0)
            (mod / "customize.sh").unlink()

            # Verify tosya-sync cryptographically re-verifies Viola on EVERY sync pass
            # and immediately clears active kernel rules + APK shadows on any tamper!
            cmake = shutil.which("cmake")
            if cmake:
                sync_build = Path(tmp) / "sync-build"
                subprocess.run(
                    [
                        cmake,
                        "-S",
                        str(ROOT / "src/tools"),
                        "-B",
                        str(sync_build),
                        "-DTOSYA_REQUIRE_VIOLA=ON",
                        f"-DVIOLA_BUILD_DIR={self.context_dir}",
                        "-DTOSYA_ENABLE_CLANG_TIDY=OFF",
                    ],
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    [cmake, "--build", str(sync_build), "--target", "tosya_sync_core", "-j4"],
                    check=True,
                    capture_output=True,
                )
                cxx = (
                    os.environ.get("CXX")
                    or shutil.which("clang++")
                    or shutil.which("c++")
                    or shutil.which("g++")
                )
                harness_src = Path(tmp) / "sync_viola_harness.cpp"
                harness_bin = Path(tmp) / "sync_viola_harness"
                harness_src.write_text(
                    r"""
#include "syncer.hpp"
#include <cassert>
#include <fstream>
#include <map>
#include <utility>

namespace {
using namespace tosya_sync;

struct FakeTransport final : TosyaTransport {
    kaux_status st{};
    std::size_t active_pairs = 0;
    std::map<std::pair<std::uint32_t, std::uint64_t>, std::uint32_t> apks;

    FakeTransport() {
        st.magic = KAUX_STATUS_MAGIC;
        st.size = sizeof(st);
        st.version = KAUX_FAMILY_VERSION;
        st.flags = KAUX_F_FIND_USER | KAUX_F_COMMIT_CREDS | KAUX_F_LOOKUP_FAST |
                   KAUX_F_D_LOOKUP | KAUX_F_UNLOCK_INODE | KAUX_F_EVICT |
                   KAUX_F_VIOLA_VERIFIED;
    }
    bool ping() override { return true; }
    bool refresh() override { return true; }
    std::optional<kaux_status> status() override { return st; }
    bool push_rules(const ExpandedPolicy& policy) override {
        active_pairs = policy.uid_pairs.size() + policy.name_pairs.size();
        st.uid_pairs = static_cast<std::uint32_t>(policy.uid_pairs.size());
        st.package_pairs = static_cast<std::uint32_t>(policy.name_pairs.size());
        st.package_names = static_cast<std::uint32_t>(policy.names.size());
        st.dir_pairs = st.uid_pairs + st.package_pairs;
        ++st.rules_generation;
        ++st.rules_attempt;
        return true;
    }
    bool push_apks(std::span<const ApkEntry> entries) override {
        for (const auto& e : entries) {
            if (e.op == KAUX_OP_DEL)
                apks.erase({e.dev, e.ino});
            else
                apks[{e.dev, e.ino}] = e.uid;
        }
        st.apk_offered = static_cast<std::uint32_t>(entries.size());
        st.apk_inodes = static_cast<std::uint32_t>(apks.size());
        return true;
    }
    int last_errno() const noexcept override { return 0; }
};
}  // namespace

int main(int argc, char** argv) {
    assert(argc == 3);
    const std::filesystem::path mod_dir = argv[1];
    const std::filesystem::path data_dir = argv[2];
    std::filesystem::create_directories(data_dir / "users/0");
    std::filesystem::create_directories(data_dir / "app");
    const auto apk_file = data_dir / "app/caller.apk";
    std::ofstream(apk_file) << "apk";
    std::ofstream(data_dir / "packages.xml")
        << "<packages>"
        << "<package name=\"com.caller\" userId=\"10100\" codePath=\"" << apk_file.string() << "\"/>"
        << "<package name=\"com.hidden\" userId=\"10200\"/>"
        << "</packages>";
    std::ofstream(data_dir / "config.json")
        << R"({"configVersion":90,"scope":{"com.caller":{"useWhitelist":false,"excludeSystemApps":false,"extraAppList":["com.hidden"],"appliedTemplates":[]}}})";

    SyncOptions opts;
    opts.viola_module_dir = mod_dir;
    opts.state_dir = mod_dir / "state";
    opts.status_prop_path = mod_dir / "module.prop";
    opts.packages_xml = data_dir / "packages.xml";
    opts.users_dir = data_dir / "users";
    opts.app_root = data_dir / "app";
    opts.config_override = data_dir / "config.json";
    opts.quiet = true;

    Logger log;
    log.configure((data_dir / "sync.log").string(), false, false);
    FakeTransport tr;
    Syncer syncer(opts, tr, log);

    // 1. Valid signed package + KAUX_F_VIOLA_VERIFIED -> sync succeeds!
    assert(syncer.sync_now("startup"));
    assert(tr.active_pairs > 0);
    assert(!tr.apks.empty());

    // 2. Tamper signed script (action.sh) mid-run -> next sync MUST fail AND wipe kernel rules + APKs!
    const auto action_path = mod_dir / "action.sh";
    const auto orig_action = [&] {
        std::ifstream in(action_path, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), {});
    }();
    std::ofstream(action_path, std::ios::binary) << orig_action << "# tampered\n";
    assert(!syncer.sync_now("manual"));
    assert(tr.active_pairs == 0);
    assert(tr.apks.empty());

    // 3. Restore action.sh -> sync recovers; then tamper viola.sig -> wipes rules again!
    std::ofstream(action_path, std::ios::binary) << orig_action;
    assert(syncer.sync_now("manual"));
    assert(tr.active_pairs > 0);

    const auto sig_path = mod_dir / "viola.sig";
    std::string sig_bytes = [&] {
        std::ifstream in(sig_path, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), {});
    }();
    sig_bytes.back() ^= 0x01;
    std::ofstream(sig_path, std::ios::binary).write(sig_bytes.data(), static_cast<std::streamsize>(sig_bytes.size()));
    assert(!syncer.sync_now("manual"));
    assert(tr.active_pairs == 0);

    // 4. Tamper customize.sh left in module_dir -> wipes rules AND writes Viola error status!
    sig_bytes.back() ^= 0x01;
    std::ofstream(sig_path, std::ios::binary).write(sig_bytes.data(), static_cast<std::streamsize>(sig_bytes.size()));
    assert(syncer.sync_now("manual"));
    assert(tr.active_pairs > 0);
    std::ofstream(mod_dir / "customize.sh", std::ios::binary) << "#!/system/bin/sh\n# repacked\n";
    assert(!syncer.sync_now("manual"));
    assert(tr.active_pairs == 0);
    {
        std::ifstream prop_in(mod_dir / "module.prop", std::ios::binary);
        const std::string prop_txt((std::istreambuf_iterator<char>(prop_in)), {});
        assert(prop_txt.find("viola❌ sync❌") != std::string::npos);
    }
    std::filesystem::remove(mod_dir / "customize.sh");

    // 5. Drop KAUX_F_VIOLA_VERIFIED in kernel status -> wipes rules AND APKs + updates prop!
    assert(syncer.sync_now("manual"));
    assert(tr.active_pairs > 0);
    assert(!tr.apks.empty());
    tr.st.flags &= ~KAUX_F_VIOLA_VERIFIED;
    assert(!syncer.sync_now("manual"));
    assert(tr.active_pairs == 0);
    assert(tr.apks.empty());
    {
        std::ifstream prop_in(mod_dir / "module.prop", std::ios::binary);
        const std::string prop_txt((std::istreambuf_iterator<char>(prop_in)), {});
        assert(prop_txt.find("viola❌ sync❌") != std::string::npos);
    }
    tr.st.flags |= KAUX_F_VIOLA_VERIFIED;

    // 6. .module.prop.* and *.sha256 smuggling MUST fail and wipe rules!
    assert(syncer.sync_now("manual"));
    assert(tr.active_pairs > 0);
    std::filesystem::create_directory(mod_dir / ".module.prop.evil");
    assert(!syncer.sync_now("manual"));
    assert(tr.active_pairs == 0);
    std::filesystem::remove(mod_dir / ".module.prop.evil");

    assert(syncer.sync_now("manual"));
    assert(tr.active_pairs > 0);
    std::filesystem::create_symlink("module.prop", mod_dir / ".module.prop.tmp.99.0");
    assert(!syncer.sync_now("manual"));
    assert(tr.active_pairs == 0);
    std::filesystem::remove(mod_dir / ".module.prop.tmp.99.0");

    assert(syncer.sync_now("manual"));
    assert(tr.active_pairs > 0);
    std::ofstream(mod_dir / "action.sh.sha256", std::ios::binary) << std::string(512, 'a');
    assert(!syncer.sync_now("manual"));
    assert(tr.active_pairs == 0);
    std::filesystem::remove(mod_dir / "action.sh.sha256");

    // 7. Tampered non-selected KMI .ko dropped into ko/ MUST fail and wipe rules!
    assert(syncer.sync_now("manual"));
    assert(tr.active_pairs > 0);
    std::ofstream(mod_dir / "ko/android12-5.10_arm64_tosya.ko", std::ios::binary)
        << "tampered-other-kmi";
    assert(!syncer.sync_now("manual"));
    assert(tr.active_pairs == 0);
    std::filesystem::remove(mod_dir / "ko/android12-5.10_arm64_tosya.ko");
    return 0;
}
""",
                    encoding="utf-8",
                )
                subprocess.run(
                    [
                        cxx,
                        "-std=c++20",
                        "-O2",
                        "-fno-exceptions",
                        "-fno-rtti",
                        "-DTOSYA_HAS_VIOLA_BUILD=1",
                        f"-I{ROOT / 'src/tools/tosya-sync'}",
                        f"-I{ROOT / 'src/include'}",
                        f"-I{ROOT / 'shared/viola'}",
                        f"-I{self.context_dir}",
                        str(harness_src),
                        str(sync_build / "libtosya_sync_core.a"),
                        str(sync_build / "libviola_crypto.a"),
                        "-o",
                        str(harness_bin),
                    ],
                    check=True,
                )
                subprocess.run(
                    [str(harness_bin), str(mod), str(Path(tmp) / "sync-data")],
                    check=True,
                )

    def test_minimal_secret_subkey_export_with_publisher_pgp_signs_cleanly(
        self,
    ) -> None:
        subkey_secret = self.command(
            "--export-secret-subkeys", f"{self.signer}!"
        )
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            ci_home = Path(tmp) / "ci-gnupg"
            ci_home.mkdir(mode=0o700)
            staged = Path(tmp) / "staged"
            shutil.copytree(self.module, staged)
            (staged / "viola.manifest").unlink()
            (staged / "viola.sig").unlink()
            (staged / "viola.pgp").unlink()
            try:
                subprocess.run(
                    [
                        self.gpg,
                        "--homedir",
                        str(ci_home),
                        "--batch",
                        "--yes",
                        "--import",
                        str(self.context_dir / "publisher.pgp"),
                    ],
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    [
                        self.gpg,
                        "--homedir",
                        str(ci_home),
                        "--batch",
                        "--yes",
                        "--import",
                    ],
                    input=subkey_secret,
                    check=True,
                    capture_output=True,
                )
                sign_args = argparse.Namespace(
                    context=str(self.context_dir),
                    module_dir=str(staged),
                    verifier=str(self.host_verifier),
                    key=None,
                    gpg=self.gpg,
                    homedir=str(ci_home),
                )
                with contextlib.redirect_stdout(io.StringIO()):
                    V.sign(sign_args)
                self.assertTrue((staged / "viola.sig").is_file())
            finally:
                subprocess.run(
                    ["gpgconf", "--homedir", str(ci_home), "--kill", "all"],
                    capture_output=True,
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
