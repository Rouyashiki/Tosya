#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Unit tests for scripts/check-scs.py ARM64 Dynamic/Static SCS verifier."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import struct
import unittest

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "check_scs", REPO / "scripts/check-scs.py"
)
assert SPEC is not None and SPEC.loader is not None
CS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CS)


def build_synthetic_ko(
    *,
    text_insns: list[int],
    fde_ops: bytes | None = None,
    eh_sec_name: str = ".init.eh_frame",
    rela_sec_name: str = ".rela.eh_frame",
    cie_aug: bytes = b"zR\x00",
    cie_caf: int = 1,
    cie_daf: int = 0x7C,
    cie_rar: int = 30,
    cie_enc: int = 0x1B,
    cie_init_ops: bytes = b"\x0c\x1f\x00",
    sym_name: str = "demo_func",
    reloc_type: int = CS.R_AARCH64_PREL32,
    extra_exec_sec: tuple[str, bytes] | None = None,
) -> bytes:
    """Build a minimal AArch64 ET_REL .ko with .text, .symtab, and optional .init.eh_frame."""
    text_bytes = b"".join(struct.pack("<I", insn) for insn in text_insns)

    strtab = b"\x00" + sym_name.encode("ascii") + b"\x00"
    # Symbol 0: null; Symbol 1: STT_FUNC (0x12 = STB_GLOBAL<<4 | STT_FUNC) in section #1 (.text)
    symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack(
        "<IBBHQQ", 1, 0x12, 0, 1, 0, len(text_bytes)
    )

    sh_names = ["", ".text", ".symtab", ".strtab", ".shstrtab"]
    has_eh = fde_ops is not None
    eh_bytes = b""
    rela_bytes = b""

    if has_eh:
        sh_names.extend([eh_sec_name, rela_sec_name])
        cie_body = (
            struct.pack("<IB", 0, 1)
            + cie_aug
            + bytes([cie_caf, cie_daf, cie_rar, 1, cie_enc])
            + cie_init_ops
        )
        while (len(cie_body) % 4) != 0:
            cie_body += b"\x00"
        cie_rec = struct.pack("<I", len(cie_body)) + cie_body

        fde_offset = len(cie_rec)
        # cie_pointer in .eh_frame is offset from (fde_offset + 4) back to CIE start (0).
        fde_body = (
            struct.pack("<III", fde_offset + 4, 0, len(text_bytes))
            + b"\x00"
            + fde_ops
        )
        while (len(fde_body) % 4) != 0:
            fde_body += b"\x00"
        fde_rec = struct.pack("<I", len(fde_body)) + fde_body
        eh_bytes = cie_rec + fde_rec + struct.pack("<I", 0)

        # Relocate FDE initial_location (fde_offset + 8) -> symbol #1 + 0
        r_info = (1 << 32) | reloc_type
        rela_bytes = struct.pack("<QQq", fde_offset + 8, r_info, 0)

    if extra_exec_sec is not None:
        sh_names.append(extra_exec_sec[0])

    shstrtab = b""
    name_offs: dict[str, int] = {}
    for name in sh_names:
        name_offs[name] = len(shstrtab)
        shstrtab += name.encode("ascii") + b"\x00"

    blobs: list[bytes] = [b"", text_bytes, symtab, strtab, shstrtab]
    if has_eh:
        blobs.extend([eh_bytes, rela_bytes])
    if extra_exec_sec is not None:
        blobs.append(extra_exec_sec[1])

    cursor = 64
    offsets: list[int] = []
    for blob in blobs:
        if cursor % 8:
            cursor += 8 - (cursor % 8)
        offsets.append(cursor if blob else 0)
        cursor += len(blob)
    if cursor % 8:
        cursor += 8 - (cursor % 8)
    e_shoff = cursor

    e_shnum = len(blobs)
    ehdr = bytearray(64)
    ehdr[:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<HHI", ehdr, 0x10, CS.ET_REL, CS.EM_AARCH64, 1)
    struct.pack_into("<Q", ehdr, 0x28, e_shoff)
    struct.pack_into("<HHHHHH", ehdr, 0x34, 64, 0, 0, 64, e_shnum, 4)

    out = bytearray(ehdr)
    for idx, blob in enumerate(blobs):
        if not blob:
            continue
        while len(out) < offsets[idx]:
            out.append(0)
        out.extend(blob)
    while len(out) < e_shoff:
        out.append(0)

    def shdr(
        name: str,
        sh_type: int,
        sh_flags: int,
        sh_offset: int,
        sh_size: int,
        sh_link: int = 0,
        sh_info: int = 0,
        sh_entsize: int = 0,
    ) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ",
            name_offs[name],
            sh_type,
            sh_flags,
            0,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            4,
            sh_entsize,
        )

    out.extend(shdr("", 0, 0, 0, 0))
    out.extend(
        shdr(".text", 1, CS.SHF_EXECINSTR, offsets[1], len(text_bytes))
    )
    out.extend(
        shdr(".symtab", CS.SHT_SYMTAB, 0, offsets[2], len(symtab), sh_link=3, sh_info=1, sh_entsize=24)
    )
    out.extend(shdr(".strtab", 3, 0, offsets[3], len(strtab)))
    out.extend(shdr(".shstrtab", 3, 0, offsets[4], len(shstrtab)))
    if has_eh:
        out.extend(
            shdr(eh_sec_name, 1, 2, offsets[5], len(eh_bytes))
        )
        out.extend(
            shdr(
                rela_sec_name,
                CS.SHT_RELA,
                0x40,
                offsets[6],
                len(rela_bytes),
                sh_link=2,
                sh_info=5,
                sh_entsize=24,
            )
        )
    if extra_exec_sec is not None:
        extra_idx = 7 if has_eh else 5
        out.extend(
            shdr(
                extra_exec_sec[0],
                1,
                CS.SHF_EXECINSTR,
                offsets[extra_idx],
                len(extra_exec_sec[1]),
            )
        )
    return bytes(out)


class CheckScsTests(unittest.TestCase):
    def test_valid_dynamic_scs_with_shrinkwrap_branch_negate_passes(self) -> None:
        # 0x00: paciasp
        # 0x04: stp x29, x30, [sp, #-16]!
        # 0x08: b +0x8 (shrink-wrapped cold exit follows at 0x0c)
        # 0x0c: ret
        # 0x10: ldp x29, x30, [sp], #16
        # 0x14: autiasp
        # 0x18: ret
        insns = [
            CS.INSN_PACIASP,
            0xA9BF7BFD,
            0x14000002,
            0xD65F03C0,
            0xA8C17BFD,
            CS.INSN_AUTIASP,
            0xD65F03C0,
        ]
        # advance 4 -> 0x2d (patches paciasp at 0x00)
        # remember_state (0x0a), advance 8 (pc=0x0c, pc-4=0x08 'b') -> 0x2d (ignored non-PAC)
        # advance 4 (pc=0x10), restore_state (0x0b)
        # advance 8 (pc=0x18, pc-4=0x14 'autiasp') -> 0x2d (patches autiasp at 0x14)
        ops = bytes([0x44, 0x2D, 0x0A, 0x48, 0x2D, 0x44, 0x0B, 0x48, 0x2D])
        ko = build_synthetic_ko(
            text_insns=insns,
            fde_ops=ops,
            rela_sec_name=".rela.init.eh_frame",
        )
        res = CS.verify_ko_bytes(ko, kmi="android16-6.12", label="valid.ko")
        self.assertEqual(res["mode"], "dynamic")
        self.assertEqual(res["patched_pac"], 1)
        self.assertEqual(res["patched_aut"], 1)

    def test_missing_epilogue_negate_ra_state_is_rejected(self) -> None:
        # Exact Clang 18..22 -Oz failure mode: prologue 0x2d present, epilogue 0x2d omitted!
        insns = [
            CS.INSN_PACIASP,
            0xA9BF7BFD,
            0xA8C17BFD,
            CS.INSN_AUTIASP,
            0xD65F03C0,
        ]
        ops = bytes([0x44, 0x2D])
        ko = build_synthetic_ko(
            text_insns=insns, fde_ops=ops, sym_name="viola_sha512_final"
        )
        with self.assertRaisesRegex(
            CS.ScsCheckError,
            r"1 unpatched PAC instruction.*viola_sha512_final\+0xc.*autiasp",
        ):
            CS.verify_ko_bytes(ko, kmi="android15-6.6", label="oz_bug.ko")

    def test_missing_prologue_negate_ra_state_is_rejected(self) -> None:
        insns = [
            CS.INSN_PACIASP,
            0xA9BF7BFD,
            0xA8C17BFD,
            CS.INSN_AUTIASP,
            0xD65F03C0,
        ]
        ops = bytes([0x50, 0x2D])
        ko = build_synthetic_ko(text_insns=insns, fde_ops=ops)
        with self.assertRaisesRegex(CS.ScsCheckError, r"paciasp"):
            CS.verify_ko_bytes(ko, kmi="android15-6.6", label="no_pro.ko")

    def test_fused_retaa_is_rejected(self) -> None:
        # Kernel scs_patch cannot split a single 4-byte retaa into pop + ret.
        insns = [CS.INSN_PACIASP, 0xD65F0BFF]
        ops = bytes([0x44, 0x2D, 0x44, 0x2D])
        ko = build_synthetic_ko(text_insns=insns, fde_ops=ops)
        with self.assertRaisesRegex(CS.ScsCheckError, r"retaa"):
            CS.verify_ko_bytes(ko, kmi="android17-6.18-kg6", label="retaa.ko")

        # Static-SCS KMIs must also reject non-HINT retaa (SIGILL on ARMv8.0..8.2).
        static_retaa = build_synthetic_ko(
            text_insns=[CS.INSN_SCS_PUSH, CS.INSN_SCS_POP, 0xD65F0BFF],
            fde_ops=None,
        )
        with self.assertRaisesRegex(CS.ScsCheckError, r"non-HINT retaa"):
            CS.verify_ko_bytes(
                static_retaa, kmi="android12-5.10", label="static_retaa.ko"
            )

    def test_advance_loc4_unhandled_on_6_6_is_rejected(self) -> None:
        insns = [CS.INSN_PACIASP, CS.INSN_AUTIASP, 0xD65F03C0]
        # 0x04 = DW_CFA_advance_loc4 (rejected with -ENOEXEC by 6.1..6.12 scs_handle_fde_frame)
        ops = bytes([0x44, 0x2D, 0x04, 0x04, 0x00, 0x00, 0x00, 0x2D])
        ko = build_synthetic_ko(text_insns=insns, fde_ops=ops)
        with self.assertRaisesRegex(
            CS.ScsCheckError, r"unhandled DWARF CFA opcode 0x04"
        ):
            CS.verify_ko_bytes(ko, kmi="android15-6.6", label="loc4.ko")

    def test_non_unit_code_alignment_factor_is_rejected(self) -> None:
        insns = [CS.INSN_PACIASP, CS.INSN_AUTIASP, 0xD65F03C0]
        ops = bytes([0x41, 0x2D, 0x41, 0x2D])
        ko = build_synthetic_ko(text_insns=insns, fde_ops=ops, cie_caf=4)
        with self.assertRaisesRegex(
            CS.ScsCheckError, r"code_alignment_factor=4"
        ):
            CS.verify_ko_bytes(ko, kmi="android15-6.6", label="caf4.ko")

    def test_dynamic_and_static_kmi_mode_mismatch_is_rejected(self) -> None:
        static_ko = build_synthetic_ko(
            text_insns=[CS.INSN_SCS_PUSH, CS.INSN_SCS_POP, 0xD65F03C0],
            fde_ops=None,
        )
        res = CS.verify_ko_bytes(
            static_ko, kmi="android12-5.10", label="static.ko"
        )
        self.assertEqual(res["mode"], "static")
        self.assertEqual(res["scs_push"], 1)
        self.assertEqual(res["scs_pop"], 1)

        with self.assertRaisesRegex(
            CS.ScsCheckError, r"missing \.init\.eh_frame"
        ):
            CS.verify_ko_bytes(
                static_ko, kmi="android15-6.6", label="missing_eh.ko"
            )

        dyn_ko = build_synthetic_ko(
            text_insns=[CS.INSN_PACIASP, CS.INSN_AUTIASP, 0xD65F03C0],
            fde_ops=bytes([0x44, 0x2D, 0x44, 0x2D]),
        )
        with self.assertRaisesRegex(
            CS.ScsCheckError, r"unexpectedly carries \.init\.eh_frame"
        ):
            CS.verify_ko_bytes(
                dyn_ko, kmi="android13-5.15", label="unexpected_eh.ko"
            )

    def test_one_byte_arm64_plt_placeholder_is_accepted(self) -> None:
        ok_ko = build_synthetic_ko(
            text_insns=[CS.INSN_SCS_PUSH, CS.INSN_SCS_POP, 0xD65F03C0],
            fde_ops=None,
            extra_exec_sec=(".plt", b"\x00"),
        )
        res = CS.verify_ko_bytes(
            ok_ko, kmi="android12-5.10", label="plt1.ko"
        )
        self.assertEqual(res["mode"], "static")

        bad_ko = build_synthetic_ko(
            text_insns=[CS.INSN_SCS_PUSH, CS.INSN_SCS_POP, 0xD65F03C0],
            fde_ops=None,
            extra_exec_sec=(".text.bad", b"\x00"),
        )
        with self.assertRaisesRegex(
            CS.ScsCheckError, r"executable section \.text\.bad size 1"
        ):
            CS.verify_ko_bytes(
                bad_ko, kmi="android12-5.10", label="bad1.ko"
            )

    def test_unmerged_eh_frame_section_is_rejected(self) -> None:
        ko = build_synthetic_ko(
            text_insns=[CS.INSN_PACIASP, CS.INSN_AUTIASP, 0xD65F03C0],
            fde_ops=bytes([0x44, 0x2D, 0x44, 0x2D]),
            eh_sec_name=".eh_frame",
        )
        with self.assertRaisesRegex(
            CS.ScsCheckError, r"unmerged \.eh_frame section"
        ):
            CS.verify_ko_bytes(ko, kmi="android15-6.6", label="unmerged.ko")

    def test_prepatched_static_scs_in_dynamic_ko_is_rejected(self) -> None:
        ko = build_synthetic_ko(
            text_insns=[CS.INSN_SCS_PUSH, CS.INSN_SCS_POP, 0xD65F03C0],
            fde_ops=bytes([0x40]),
        )
        with self.assertRaisesRegex(
            CS.ScsCheckError, r"pre-patched static x18 SCS instruction"
        ):
            CS.verify_ko_bytes(ko, kmi="android15-6.6", label="mixed_scs.ko")

    def test_prel64_on_sdata4_fde_initial_location_is_rejected(self) -> None:
        ko = build_synthetic_ko(
            text_insns=[CS.INSN_PACIASP, CS.INSN_AUTIASP, 0xD65F03C0],
            fde_ops=bytes([0x44, 0x2D, 0x44, 0x2D]),
            reloc_type=CS.R_AARCH64_PREL64,
        )
        with self.assertRaisesRegex(
            CS.ScsCheckError, r"expected R_AARCH64_PREL32"
        ):
            CS.verify_ko_bytes(ko, kmi="android15-6.6", label="prel64.ko")


if __name__ == "__main__":
    unittest.main(verbosity=2)
