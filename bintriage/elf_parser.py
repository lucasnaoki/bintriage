"""Pure-Python static Linux ELF32 / ELF64 parser (read-only, zero execution)."""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Tuple

from .entropy import evaluate_section_packing, shannon_entropy
from .models import ImportEntry, SectionInfo

ELF_MACHINES = {
    0x03: "x86 (i386)",
    0x08: "MIPS",
    0x14: "PowerPC",
    0x15: "PowerPC64",
    0x28: "ARM",
    0x3E: "x86_64 (AMD64)",
    0xB7: "ARM64 (AArch64)",
    0xF3: "RISC-V",
}

ELF_TYPES = {
    1: "Relocatable (ET_REL)",
    2: "Executable (ET_EXEC)",
    3: "Shared Object / PIE (ET_DYN)",
    4: "Core Dump (ET_CORE)",
}

PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

SHT_DYNAMIC = 6
SHT_DYNSYM = 11
SHT_STRTAB = 3

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

DT_NEEDED = 1
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1


def _read_cstring(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("utf-8", errors="replace")


def parse_elf(
    data: bytes, entropy_threshold: float = 7.0
) -> Tuple[Dict[str, Any], List[SectionInfo], List[ImportEntry], List[str], List[str]]:
    """Parse a Linux ELF32/ELF64 binary from raw bytes.

    Returns (meta_updates, sections, imports, exports, warnings).
    """
    warnings: List[str] = []
    meta: Dict[str, Any] = {}
    sections: List[SectionInfo] = []
    imports: List[ImportEntry] = []
    exports: List[str] = []

    if len(data) < 52 or data[:4] != b"\x7fELF":
        warnings.append("File does not start with valid ELF magic bytes.")
        return meta, sections, imports, exports, warnings

    ei_class = data[4]
    ei_data = data[5]
    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"

    meta["bits"] = 64 if is_64 else 32
    meta["endianness"] = "little" if ei_data == 1 else "big"

    if is_64:
        if len(data) < 64:
            warnings.append("ELF64 header truncated.")
            return meta, sections, imports, exports, warnings
        e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff, _e_flags, _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff, _e_flags, _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHIIIIIHHHHHH", data, 16
        )

    meta["architecture"] = ELF_MACHINES.get(e_machine, f"Unknown (0x{e_machine:02x})")
    meta["entry_point"] = f"0x{e_entry:016x}" if is_64 else f"0x{e_entry:08x}"
    meta["subsystem"] = ELF_TYPES.get(e_type, f"Unknown ({e_type})")

    # Program headers for security mitigations
    nx_enabled: bool | None = None
    has_relro = False
    interpreter = None

    if e_phoff and e_phnum and e_phentsize:
        for i in range(min(e_phnum, 128)):
            poff = e_phoff + i * e_phentsize
            if poff + e_phentsize > len(data):
                break
            if is_64:
                p_type, p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
                    f"{endian}IIQQQQ", data, poff
                )
            else:
                p_type, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags = struct.unpack_from(
                    f"{endian}IIIIIII", data, poff
                )
            if p_type == PT_GNU_STACK:
                nx_enabled = not bool(p_flags & 0x1)  # PF_X == 1
            elif p_type == PT_GNU_RELRO:
                has_relro = True
            elif p_type == PT_INTERP and p_filesz > 0 and p_offset + p_filesz <= len(data):
                interpreter = _read_cstring(data, p_offset, p_filesz)

    # Parse Section Headers
    shdrs: List[Dict[str, int]] = []
    if e_shoff and e_shnum and e_shentsize:
        for i in range(min(e_shnum, 256)):
            soff = e_shoff + i * e_shentsize
            if soff + e_shentsize > len(data):
                warnings.append(f"ELF section header table truncated at index {i}.")
                break
            if is_64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_align, sh_entsize = struct.unpack_from(
                    f"{endian}IIQQQQIIQQ", data, soff
                )
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_align, sh_entsize = struct.unpack_from(
                    f"{endian}IIIIIIIIII", data, soff
                )
            shdrs.append(
                {
                    "name_off": sh_name,
                    "type": sh_type,
                    "flags": sh_flags,
                    "addr": sh_addr,
                    "offset": sh_offset,
                    "size": sh_size,
                    "link": sh_link,
                    "entsize": sh_entsize,
                }
            )
    else:
        warnings.append("ELF section header table stripped or absent (common in packed ELF binaries).")

    shstr_off = 0
    if 0 <= e_shstrndx < len(shdrs):
        shstr_off = shdrs[e_shstrndx]["offset"]

    needed_libs: List[str] = []
    imported_funcs: List[str] = []
    bind_now = False
    has_stack_canary = False

    for idx, sh in enumerate(shdrs):
        if idx == 0 and sh["size"] == 0 and sh["type"] == 0:
            continue
        name = _read_cstring(data, shstr_off + sh["name_off"]) if shstr_off else f"sec_{idx}"
        if not name:
            name = f"sec_{idx}"

        flags = sh["flags"]
        perms = ""
        perms += "R" if (flags & SHF_ALLOC) else "-"
        perms += "W" if (flags & SHF_WRITE) else "-"
        perms += "X" if (flags & SHF_EXECINSTR) else "-"

        # SHT_NOBITS == 8 (.bss has no bytes on disk)
        raw_size = 0 if sh["type"] == 8 else sh["size"]
        sec_bytes = (
            data[sh["offset"] : min(len(data), sh["offset"] + raw_size)]
            if raw_size > 0 and sh["offset"] < len(data)
            else b""
        )
        ent = shannon_entropy(sec_bytes)
        is_high_ent, pack_inds = evaluate_section_packing(
            name=name,
            entropy=ent,
            raw_size=raw_size,
            virtual_size=sh["size"],
            permissions=perms,
            entropy_threshold=entropy_threshold,
        )

        sections.append(
            SectionInfo(
                name=name,
                virtual_address=f"0x{sh['addr']:016x}" if is_64 else f"0x{sh['addr']:08x}",
                virtual_size=sh["size"],
                raw_offset=sh["offset"],
                raw_size=raw_size,
                entropy=ent,
                permissions=perms,
                is_high_entropy=is_high_ent,
                is_wx=("W" in perms and "X" in perms),
                packing_indicators=pack_inds,
            )
        )

        # Parse .dynamic for DT_NEEDED and BIND_NOW
        if sh["type"] == SHT_DYNAMIC and sh["entsize"] > 0:
            strtab_idx = sh["link"]
            dynstr_off = shdrs[strtab_idx]["offset"] if 0 <= strtab_idx < len(shdrs) else 0
            count = sh["size"] // sh["entsize"]
            for j in range(min(count, 512)):
                doff = sh["offset"] + j * sh["entsize"]
                if doff + sh["entsize"] > len(data):
                    break
                if is_64:
                    d_tag, d_val = struct.unpack_from(f"{endian}qQ", data, doff)
                else:
                    d_tag, d_val = struct.unpack_from(f"{endian}iI", data, doff)
                if d_tag == 0:
                    break
                if d_tag == DT_NEEDED and dynstr_off:
                    lib = _read_cstring(data, dynstr_off + d_val)
                    if lib:
                        needed_libs.append(lib)
                elif d_tag == DT_BIND_NOW:
                    bind_now = True
                elif d_tag == DT_FLAGS and (d_val & DF_BIND_NOW):
                    bind_now = True
                elif d_tag == DT_FLAGS_1 and (d_val & DF_1_NOW):
                    bind_now = True

        # Parse .dynsym for imported / exported symbols
        if sh["type"] == SHT_DYNSYM and sh["entsize"] > 0:
            strtab_idx = sh["link"]
            dynstr_off = shdrs[strtab_idx]["offset"] if 0 <= strtab_idx < len(shdrs) else 0
            count = sh["size"] // sh["entsize"]
            for j in range(1, min(count, 4096)):
                syoff = sh["offset"] + j * sh["entsize"]
                if syoff + sh["entsize"] > len(data):
                    break
                if is_64:
                    st_name, st_info, _st_other, st_shndx, _st_val, _st_size = struct.unpack_from(
                        f"{endian}IBBHQQ", data, syoff
                    )
                else:
                    st_name, _st_val, _st_size, st_info, _st_other, st_shndx = struct.unpack_from(
                        f"{endian}IIIBBH", data, syoff
                    )
                sym_name = _read_cstring(data, dynstr_off + st_name) if dynstr_off else ""
                if not sym_name:
                    continue
                if sym_name == "__stack_chk_fail":
                    has_stack_canary = True
                if st_shndx == 0:  # SHN_UNDEF -> imported external symbol
                    imported_funcs.append(sym_name)
                elif (st_info & 0xF) == 2:  # STT_FUNC -> exported function
                    exports.append(sym_name)

    if needed_libs or imported_funcs:
        if needed_libs:
            imports.append(
                ImportEntry(
                    library=", ".join(needed_libs),
                    functions=sorted(set(imported_funcs)),
                )
            )
        else:
            imports.append(
                ImportEntry(
                    library="(dynamic symbols)",
                    functions=sorted(set(imported_funcs)),
                )
            )

    relro_status = "Full RELRO" if (has_relro and bind_now) else ("Partial RELRO" if has_relro else "No RELRO")
    meta["security_features"] = {
        "PIE": e_type == 3,
        "NX Stack": nx_enabled if nx_enabled is not None else "Unknown",
        "RELRO": relro_status,
        "Stack Canary": has_stack_canary,
        "Interpreter": interpreter or "None (Static)",
    }

    return meta, sections, imports, exports[:200], warnings
