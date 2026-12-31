#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Verify ARM64 kernel module Shadow Call Stack (SCS) unwind/patching parity.

On Dynamic-SCS GKI kernels (android14-5.15 through android17-6.18-*), non-PAC
ARMv8.0..ARMv8.2 CPUs run scs_patch() / __pi_scs_patch() in module_finalize()
over .init.eh_frame to rewrite every paciasp/autiasp pair into x18 SCS
push/pop instructions. If any compiler flag (such as -Oz in Clang >= 18) omits
epilogue DW_CFA_AARCH64_negate_ra_state (0x2d), or emits a DWARF CFA opcode
unsupported by 6.1..6.12 scs_handle_fde_frame(), unpatched PAC instructions or
aborted FDE passes corrupt x18 at runtime.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
import sys

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_REL = 1
EM_AARCH64 = 183

SHT_SYMTAB = 2
SHT_RELA = 4
SHT_NOBITS = 8
SHF_EXECINSTR = 0x4
STT_SECTION = 3

R_AARCH64_PREL64 = 260
R_AARCH64_PREL32 = 261

INSN_PACIASP = 0xD503233F
INSN_AUTIASP = 0xD50323BF
INSN_SCS_PUSH = 0xF800865E
INSN_SCS_POP = 0xF85F8E5E

NON_HINT_PAC_RETURN_INSNS = {
    0xD65F0BFF: "retaa",
    0xD65F0FFF: "retab",
}
PAC_RETURN_INSNS = {
    INSN_PACIASP: "paciasp",
    INSN_AUTIASP: "autiasp",
    0xD503237F: "pacibsp",
    0xD50323FF: "autibsp",
    **NON_HINT_PAC_RETURN_INSNS,
    0xD503211F: "pacia1716",
    0xD503219F: "autia1716",
}

STATIC_SCS_KMIS = frozenset(
    {
        "android12-5.10",
        "android13-5.10",
        "android13-5.15",
    }
)
DYNAMIC_SCS_KMIS = frozenset(
    {
        "android14-5.15",
        "android14-6.1",
        "android15-6.6",
        "android16-6.12",
        "android17-6.18-kg5",
        "android17-6.18-kg6",
    }
)
ALL_KMIS = STATIC_SCS_KMIS | DYNAMIC_SCS_KMIS

SINGLE_LEB_OPS = frozenset({0x06, 0x08, 0x0D, 0x0E, 0x13})
DOUBLE_LEB_OPS = frozenset({0x05, 0x0C})
ZERO_OP_OPS = frozenset({0x00, 0x0A, 0x0B})


class ScsCheckError(ValueError):
    """Raised when a kernel module violates static or dynamic SCS invariants."""


def _cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        raise ScsCheckError(f"string table offset {offset} out of bounds")
    end = blob.find(b"\x00", offset)
    if end < 0:
        raise ScsCheckError(f"unterminated string at offset {offset}")
    return blob[offset:end].decode("utf-8", errors="replace")


def _skip_leb128(buf: bytes, pos: int, label: str) -> int:
    start = pos
    while pos < len(buf):
        byte = buf[pos]
        pos += 1
        if (byte & 0x80) == 0:
            if pos - start > 10:
                raise ScsCheckError(f"{label}: oversized LEB128 operand")
            return pos
    raise ScsCheckError(f"{label}: truncated LEB128 operand")


def infer_kmi(path: Path) -> str | None:
    name = path.name
    suffix = "_arm64_tosya.ko"
    if name.endswith(suffix):
        return name[: -len(suffix)]
    return None


def _resolve_symbol(
    func_syms: dict[int, list[tuple[int, int, str]]], sec_idx: int, offset: int
) -> str:
    best_name = None
    best_start = -1
    for start, size, name in func_syms.get(sec_idx, ()):
        if size > 0 and start <= offset < start + size:
            return f"{name}+{offset - start:#x}"
        if start <= offset and start >= best_start:
            best_start = start
            best_name = name
    if best_name is not None:
        return f"{best_name}+{offset - best_start:#x}"
    return f"+{offset:#x}"


def verify_ko_bytes(
    data: bytes, kmi: str | None = None, label: str = "<ko>"
) -> dict[str, int | str]:
    if kmi is not None and kmi not in ALL_KMIS:
        raise ScsCheckError(f"{label}: unsupported KMI '{kmi}'")

    if len(data) < 64 or data[:4] != ELF_MAGIC:
        raise ScsCheckError(f"{label}: not a 64-bit ELF image")
    if data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        raise ScsCheckError(f"{label}: expected little-endian ELF64")

    e_type, e_machine = struct.unpack_from("<HH", data, 0x10)
    if e_type != ET_REL or e_machine != EM_AARCH64:
        raise ScsCheckError(
            f"{label}: expected ET_REL EM_AARCH64 (.ko), got type={e_type} machine={e_machine}"
        )

    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if (
        e_shnum == 0
        or e_shentsize < 64
        or e_shstrndx >= e_shnum
        or e_shoff + e_shnum * e_shentsize > len(data)
    ):
        raise ScsCheckError(f"{label}: malformed ELF64 section header table")

    raw_secs: list[tuple[int, int, int, int, int, int, int, int]] = []
    for idx in range(e_shnum):
        base = e_shoff + idx * e_shentsize
        (
            sh_name,
            sh_type,
            sh_flags,
            _sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
        ) = struct.unpack_from("<IIQQQQII", data, base)
        if sh_type != SHT_NOBITS and sh_offset + sh_size > len(data):
            raise ScsCheckError(
                f"{label}: section #{idx} exceeds file bounds"
            )
        raw_secs.append(
            (
                idx,
                sh_name,
                sh_type,
                sh_flags,
                sh_offset,
                sh_size,
                sh_link,
                sh_info,
            )
        )

    _, _, shstr_type, _, shstr_off, shstr_sz, _, _ = raw_secs[e_shstrndx]
    if shstr_type == SHT_NOBITS:
        raise ScsCheckError(f"{label}: invalid SHT_NOBITS section string table")
    shstr = data[shstr_off : shstr_off + shstr_sz]

    sections = []
    init_eh_sections = []
    stray_eh_sections = []
    exec_bufs: dict[int, tuple[str, bytearray]] = {}
    for (
        idx,
        sh_name,
        sh_type,
        sh_flags,
        sh_offset,
        sh_size,
        sh_link,
        sh_info,
    ) in raw_secs:
        name = _cstr(shstr, sh_name)
        sec = (idx, name, sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_info)
        sections.append(sec)
        if name == ".init.eh_frame":
            if sh_type == SHT_NOBITS:
                raise ScsCheckError(f"{label}: {name} cannot be SHT_NOBITS")
            init_eh_sections.append(sec)
        elif name == ".eh_frame":
            stray_eh_sections.append(sec)
        if (sh_flags & SHF_EXECINSTR) != 0 and sh_type != SHT_NOBITS:
            if (
                name in (".plt", ".init.plt", ".text.ftrace_trampoline")
                and sh_size == 1
                and data[sh_offset : sh_offset + 1] == b"\x00"
            ):
                continue
            if (sh_size & 3) != 0:
                raise ScsCheckError(
                    f"{label}: executable section {name} size {sh_size} is not 4-byte aligned"
                )
            exec_bufs[idx] = (
                name,
                bytearray(data[sh_offset : sh_offset + sh_size]),
            )

    if not exec_bufs:
        raise ScsCheckError(f"{label}: no executable sections found")

    if stray_eh_sections:
        raise ScsCheckError(
            f"{label}: unmerged .eh_frame section present; ARM64 module_finalize() "
            "only patches .init.eh_frame"
        )

    if kmi is None:
        mode = "dynamic" if init_eh_sections else "static"
    elif kmi in STATIC_SCS_KMIS:
        mode = "static"
    else:
        mode = "dynamic"

    if mode == "static":
        if init_eh_sections:
            raise ScsCheckError(
                f"{label}: static-SCS KMI '{kmi}' unexpectedly carries .init.eh_frame"
            )
        scs_push = 0
        scs_pop = 0
        for sname, sbuf in exec_bufs.values():
            for off in range(0, len(sbuf), 4):
                insn = struct.unpack_from("<I", sbuf, off)[0]
                bad_pac = NON_HINT_PAC_RETURN_INSNS.get(insn)
                if bad_pac is not None:
                    raise ScsCheckError(
                        f"{label}: static-SCS KMI '{kmi or 'auto'}' contains non-HINT "
                        f"{bad_pac} at {sname}:{off:#x} (SIGILL on non-PAC ARMv8.0..8.2)"
                    )
                if insn == INSN_SCS_PUSH:
                    scs_push += 1
                elif insn == INSN_SCS_POP:
                    scs_pop += 1
        if scs_push == 0 or scs_pop == 0:
            raise ScsCheckError(
                f"{label}: static-SCS KMI '{kmi or 'auto'}' lacks static x18 SCS push/pop instructions "
                f"(push={scs_push}, pop={scs_pop})"
            )
        return {
            "mode": "static",
            "scs_push": scs_push,
            "scs_pop": scs_pop,
            "patched_pac": 0,
            "patched_aut": 0,
        }

    if len(init_eh_sections) != 1:
        if not init_eh_sections:
            raise ScsCheckError(
                f"{label}: dynamic-SCS KMI '{kmi}' is missing .init.eh_frame"
            )
        raise ScsCheckError(
            f"{label}: expected exactly 1 .init.eh_frame section, found {len(init_eh_sections)}"
        )

    func_syms: dict[int, list[tuple[int, int, str]]] = {}
    for _idx, _name, sh_type, _sh_flags, sh_off, sh_sz, sh_link, _ in sections:
        if sh_type != SHT_SYMTAB or sh_link >= len(sections):
            continue
        str_sec = sections[sh_link]
        if str_sec[2] == SHT_NOBITS:
            raise ScsCheckError(f"{label}: invalid SHT_NOBITS symbol string table")
        strtab = data[str_sec[4] : str_sec[4] + str_sec[5]]
        for off in range(0, sh_sz - (sh_sz % 24), 24):
            st_name, st_info, _other, st_shndx, st_val, st_sz = (
                struct.unpack_from("<IBBHQQ", data, sh_off + off)
            )
            st_type = st_info & 0xF
            if st_name == 0 or st_type == STT_SECTION or st_shndx not in exec_bufs:
                continue
            sym_name = _cstr(strtab, st_name)
            if sym_name.startswith("$"):
                continue
            func_syms.setdefault(st_shndx, []).append(
                (st_val, st_sz, sym_name)
            )

    for sec_idx, (sec_name, sbuf) in exec_bufs.items():
        for off in range(0, len(sbuf), 4):
            insn = struct.unpack_from("<I", sbuf, off)[0]
            if insn in (INSN_SCS_PUSH, INSN_SCS_POP):
                sym = _resolve_symbol(func_syms, sec_idx, off)
                raise ScsCheckError(
                    f"{label}: dynamic-SCS module contains pre-patched static x18 SCS instruction "
                    f"at {sec_name}:{off:#x} ({sym})"
                )

    patched_pac = 0
    patched_aut = 0
    fde_count = 0

    eh_idx, eh_name, _, _, eh_off, eh_sz, _, _ = init_eh_sections[0]
    if eh_sz < 8:
        raise ScsCheckError(f"{label}: {eh_name} is empty or truncated")
    relas = [
        sec for sec in sections if sec[2] == SHT_RELA and sec[7] == eh_idx
    ]
    if len(relas) != 1:
        raise ScsCheckError(
            f"{label}: expected exactly 1 SHT_RELA section for {eh_name}, found {len(relas)}"
        )
    _, rela_name, _, _, r_off, r_sz, sym_idx, _ = relas[0]
    if (r_sz % 24) != 0 or sym_idx >= len(sections):
        raise ScsCheckError(f"{label}: malformed {rela_name}")
    sym_sec = sections[sym_idx]
    if sym_sec[2] != SHT_SYMTAB or (sym_sec[5] % 24) != 0:
        raise ScsCheckError(
            f"{label}: {rela_name} does not reference a valid SHT_SYMTAB"
        )
    sym_off, sym_sz = sym_sec[4], sym_sec[5]
    nsyms = sym_sz // 24

    relmap: dict[int, tuple[int, int, int]] = {}
    for k in range(0, r_sz, 24):
        ro, ri, ra = struct.unpack_from("<QQq", data, r_off + k)
        s_idx = ri >> 32
        r_type = ri & 0xFFFFFFFF
        if s_idx >= nsyms:
            raise ScsCheckError(
                f"{label}: {rela_name} symbol index {s_idx} out of range"
            )
        if r_type not in (R_AARCH64_PREL32, R_AARCH64_PREL64):
            raise ScsCheckError(
                f"{label}: unsupported relocation type {r_type} in {rela_name} at {ro:#x}"
            )
        _sn, _si, _so, st_shndx, st_val, _ss = struct.unpack_from(
            "<IBBHQQ", data, sym_off + s_idx * 24
        )
        relmap[ro] = (r_type, st_shndx, st_val + ra)

    eh = data[eh_off : eh_off + eh_sz]
    valid_cies: set[int] = set()
    pos = 0
    while pos < len(eh):
        if pos + 4 > len(eh):
            raise ScsCheckError(
                f"{label}: truncated frame length in {eh_name} at {pos:#x}"
            )
        ln = struct.unpack_from("<I", eh, pos)[0]
        if ln == 0:
            trailing = eh[pos + 4 :]
            if any(b != 0 for b in trailing):
                raise ScsCheckError(
                    f"{label}: non-zero data after terminator in {eh_name} at {pos:#x}"
                )
            break
        if ln == 0xFFFFFFFF:
            raise ScsCheckError(
                f"{label}: 64-bit DWARF frame unsupported by kernel scs_patch in {eh_name} at {pos:#x}"
            )
        end = pos + 4 + ln
        if ln < 4 or (ln & 3) != 0 or end > len(eh):
            raise ScsCheckError(
                f"{label}: invalid or unaligned frame length {ln} in {eh_name} at {pos:#x}"
            )

        cid = struct.unpack_from("<I", eh, pos + 4)[0]
        if cid == 0:
            if end < pos + 17:
                raise ScsCheckError(
                    f"{label}: truncated CIE in {eh_name} at {pos:#x}"
                )
            ver = eh[pos + 8]
            if ver not in (1, 3):
                raise ScsCheckError(
                    f"{label}: unsupported CIE version {ver} in {eh_name} at {pos:#x}"
                )
            if eh[pos + 9 : pos + 12] != b"zR\x00":
                raise ScsCheckError(
                    f"{label}: CIE at {eh_name}+{pos:#x} must use augmentation 'zR'"
                )
            caf = eh[pos + 12]
            daf = eh[pos + 13]
            rar = eh[pos + 14]
            aug_len = eh[pos + 15]
            fde_enc = eh[pos + 16]
            if caf != 1:
                raise ScsCheckError(
                    f"{label}: CIE at {eh_name}+{pos:#x} has code_alignment_factor={caf} "
                    "(must be 1 for 6.1..6.12 scs_patch compatibility)"
                )
            if (daf & 0x80) != 0:
                raise ScsCheckError(
                    f"{label}: CIE at {eh_name}+{pos:#x} has multi-byte data_alignment_factor"
                )
            if rar != 30:
                raise ScsCheckError(
                    f"{label}: CIE at {eh_name}+{pos:#x} return_address_register={rar} (expected 30)"
                )
            if aug_len != 1 or fde_enc != 0x1B:
                raise ScsCheckError(
                    f"{label}: CIE at {eh_name}+{pos:#x} aug_len={aug_len} encoding={fde_enc:#x} "
                    "(expected len=1, DW_EH_PE_pcrel|DW_EH_PE_sdata4=0x1b)"
                )
            cie_ops = eh[pos + 17 : end]
            cq = 0
            while cq < len(cie_ops):
                cop = cie_ops[cq]
                cq += 1
                chi = cop & 0xC0
                if chi in (0x40, 0xC0) or cop in ZERO_OP_OPS:
                    continue
                if chi == 0x80 or cop in SINGLE_LEB_OPS:
                    cq = _skip_leb128(cie_ops, cq, f"{label}:{eh_name}+{pos:#x}")
                elif cop in DOUBLE_LEB_OPS:
                    cq = _skip_leb128(cie_ops, cq, f"{label}:{eh_name}+{pos:#x}")
                    cq = _skip_leb128(cie_ops, cq, f"{label}:{eh_name}+{pos:#x}")
                elif cop == 0x02 and cq + 1 <= len(cie_ops):
                    cq += 1
                elif cop == 0x03 and cq + 2 <= len(cie_ops):
                    cq += 2
                elif cop == 0x2D:
                    raise ScsCheckError(
                        f"{label}: CIE at {eh_name}+{pos:#x} contains 0x2d initial instruction ignored by scs_patch"
                    )
                else:
                    raise ScsCheckError(
                        f"{label}: unsupported initial CFA opcode {cop:#04x} in CIE at {eh_name}+{pos:#x}"
                    )
            valid_cies.add(pos)
        else:
            cie_pos = (pos + 4) - cid
            if cie_pos not in valid_cies:
                raise ScsCheckError(
                    f"{label}: FDE at {eh_name}+{pos:#x} references invalid CIE {cie_pos:#x}"
                )
            if end < pos + 17:
                raise ScsCheckError(
                    f"{label}: truncated FDE header at {eh_name}+{pos:#x}"
                )
            if (pos + 8) not in relmap:
                raise ScsCheckError(
                    f"{label}: FDE at {eh_name}+{pos:#x} lacks initial_location relocation"
                )
            r_type, t_sec, fn_pc = relmap[pos + 8]
            if r_type != R_AARCH64_PREL32:
                raise ScsCheckError(
                    f"{label}: FDE at {eh_name}+{pos:#x} uses relocation type {r_type} "
                    "(expected R_AARCH64_PREL32 for sdata4 initial_location)"
                )
            if t_sec not in exec_bufs:
                raise ScsCheckError(
                    f"{label}: FDE at {eh_name}+{pos:#x} targets non-executable section #{t_sec}"
                )
            sec_name, t_buf = exec_bufs[t_sec]
            addr_range = struct.unpack_from("<i", eh, pos + 12)[0]
            if (
                fn_pc < 0
                or addr_range <= 0
                or (fn_pc & 3) != 0
                or (addr_range & 3) != 0
                or fn_pc + addr_range > len(t_buf)
            ):
                raise ScsCheckError(
                    f"{label}: FDE at {eh_name}+{pos:#x} range [{fn_pc:#x}, {fn_pc + addr_range:#x}) "
                    f"invalid for {sec_name} (size {len(t_buf):#x})"
                )
            fde_aug_len = eh[pos + 16]
            if (fde_aug_len & 0x80) != 0 or pos + 17 + fde_aug_len > end:
                raise ScsCheckError(
                    f"{label}: FDE at {eh_name}+{pos:#x} invalid augmentation length {fde_aug_len:#x}"
                )

            fn_sym = _resolve_symbol(func_syms, t_sec, fn_pc)
            body = eh[pos + 17 + fde_aug_len : end]
            pc = fn_pc
            q = 0
            while q < len(body):
                op = body[q]
                q += 1
                hi = op & 0xC0
                if hi == 0x40:
                    pc += op & 0x3F
                elif hi == 0x80:
                    q = _skip_leb128(
                        body, q, f"{label}:{eh_name}+{pos:#x} ({fn_sym})"
                    )
                elif hi == 0xC0 or op in ZERO_OP_OPS:
                    pass
                elif op == 0x02:
                    if q + 1 > len(body):
                        raise ScsCheckError(
                            f"{label}: truncated DW_CFA_advance_loc1 in {fn_sym}"
                        )
                    pc += body[q]
                    q += 1
                elif op == 0x03:
                    if q + 2 > len(body):
                        raise ScsCheckError(
                            f"{label}: truncated DW_CFA_advance_loc2 in {fn_sym}"
                        )
                    pc += struct.unpack_from("<H", body, q)[0]
                    q += 2
                elif op in SINGLE_LEB_OPS:
                    q = _skip_leb128(
                        body, q, f"{label}:{eh_name}+{pos:#x} ({fn_sym})"
                    )
                elif op in DOUBLE_LEB_OPS:
                    q = _skip_leb128(
                        body, q, f"{label}:{eh_name}+{pos:#x} ({fn_sym})"
                    )
                    q = _skip_leb128(
                        body, q, f"{label}:{eh_name}+{pos:#x} ({fn_sym})"
                    )
                elif op == 0x2D:
                    if (
                        pc < fn_pc + 4
                        or pc > fn_pc + addr_range
                        or (pc & 3) != 0
                    ):
                        raise ScsCheckError(
                            f"{label}: out-of-range DW_CFA_AARCH64_negate_ra_state at pc={pc:#x} in {fn_sym}"
                        )
                    insn = struct.unpack_from("<I", t_buf, pc - 4)[0]
                    if insn == INSN_PACIASP:
                        struct.pack_into(
                            "<I", t_buf, pc - 4, INSN_SCS_PUSH
                        )
                        patched_pac += 1
                    elif insn == INSN_AUTIASP:
                        struct.pack_into("<I", t_buf, pc - 4, INSN_SCS_POP)
                        patched_aut += 1
                else:
                    raise ScsCheckError(
                        f"{label}: unhandled DWARF CFA opcode {op:#04x} in FDE {eh_name}+{pos:#x} "
                        f"({sec_name}:{fn_sym}) -- kernel scs_patch will abort"
                    )
            fde_count += 1
        pos = end

    if fde_count == 0:
        raise ScsCheckError(f"{label}: {eh_name} contains zero FDEs")

    unpatched: list[str] = []
    for sec_idx, (sec_name, sbuf) in exec_bufs.items():
        for off in range(0, len(sbuf), 4):
            insn = struct.unpack_from("<I", sbuf, off)[0]
            mnemonic = PAC_RETURN_INSNS.get(insn)
            if mnemonic is not None:
                sym = _resolve_symbol(func_syms, sec_idx, off)
                unpatched.append(f"{sec_name}:{off:#x} ({sym}) {mnemonic}")

    if unpatched:
        preview = ", ".join(unpatched[:8])
        more = (
            f" (+{len(unpatched) - 8} more)" if len(unpatched) > 8 else ""
        )
        raise ScsCheckError(
            f"{label}: {len(unpatched)} unpatched PAC instruction(s) remain after scs_patch: "
            f"{preview}{more}"
        )

    return {
        "mode": "dynamic",
        "fdes": fde_count,
        "patched_pac": patched_pac,
        "patched_aut": patched_aut,
    }


def verify_ko_file(
    path: Path, kmi: str | None = None
) -> dict[str, int | str]:
    resolved_kmi = kmi if kmi is not None else infer_kmi(path)
    return verify_ko_bytes(
        path.read_bytes(), kmi=resolved_kmi, label=path.name
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--kmi",
        default=None,
        help="Explicit KMI name (inferred from <kmi>_arm64_tosya.ko when omitted)",
    )
    parser.add_argument(
        "modules",
        nargs="*",
        type=Path,
        help="Kernel module .ko path(s) to check (default: build/ko/*.ko)",
    )
    args = parser.parse_args(argv)

    modules = list(args.modules)
    if not modules:
        repo = Path(__file__).resolve().parents[1]
        modules = sorted((repo / "build/ko").glob("*.ko"))
    if not modules:
        print("check-scs: no .ko files specified or found in build/ko/", file=sys.stderr)
        return 2
    if args.kmi is not None and len(modules) > 1:
        print("check-scs: --kmi can only be used with a single .ko file", file=sys.stderr)
        return 2

    failed = False
    for ko in modules:
        if not ko.is_file():
            print(f"FAIL {ko}: file not found", file=sys.stderr)
            failed = True
            continue
        kmi = args.kmi if args.kmi is not None else infer_kmi(ko)
        tag = kmi or ko.name
        try:
            info = verify_ko_file(ko, kmi=kmi)
            if info["mode"] == "dynamic":
                print(
                    f"ok   {tag}: dynamic-scs ({info['fdes']} FDEs, "
                    f"patched paciasp={info['patched_pac']} autiasp={info['patched_aut']}, 0 unpatched)"
                )
            else:
                print(
                    f"ok   {tag}: static-scs "
                    f"(x18 push={info['scs_push']} pop={info['scs_pop']})"
                )
        except ScsCheckError as exc:
            print(f"FAIL {tag}: {exc}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
