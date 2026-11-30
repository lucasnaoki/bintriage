"""Pure-Python static Windows PE32 / PE32+ parser (read-only, zero execution)."""

from __future__ import annotations

import datetime
import hashlib
import struct
from typing import Any, Dict, List, Optional, Tuple

from .entropy import evaluate_section_packing, shannon_entropy
from .models import ImportEntry, SectionInfo

PE_MACHINES = {
    0x014C: ("x86 (i386)", 32),
    0x8664: ("x86_64 (AMD64)", 64),
    0x01C0: ("ARM", 32),
    0x01C4: ("ARMv7 Thumb-2", 32),
    0xAA64: ("ARM64 (AArch64)", 64),
    0x0200: ("IA-64 (Itanium)", 64),
}

PE_SUBSYSTEMS = {
    0: "Unknown",
    1: "Native",
    2: "Windows GUI",
    3: "Windows CUI (Console)",
    5: "OS/2 CUI",
    7: "POSIX CUI",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    14: "Xbox",
    16: "Windows Boot Application",
}

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000


def _read_cstring(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("ascii", errors="replace")


def _rva_to_offset(rva: int, sections_raw: List[Dict[str, int]]) -> Optional[int]:
    if rva == 0:
        return None
    for sec in sections_raw:
        va = sec["va"]
        span = max(sec["vsize"], sec["rsize"])
        if va <= rva < va + span:
            delta = rva - va
            if delta < sec["rsize"]:
                return sec["roff"] + delta
            return None
    return None


def _compute_imphash(imports: List[ImportEntry]) -> Optional[str]:
    """Compute Mandiant-compatible PE imphash from imported DLLs and functions."""
    if not imports:
        return None
    impstrs: List[str] = []
    exts = (".ocx", ".sys", ".dll")
    for entry in imports:
        dll = entry.library.lower()
        for ext in exts:
            if dll.endswith(ext):
                dll = dll[: -len(ext)]
                break
        for fn in entry.functions:
            if fn:
                impstrs.append(f"{dll}.{fn.lower()}")
    if not impstrs:
        return None
    return hashlib.md5(",".join(impstrs).encode("ascii", errors="ignore")).hexdigest()


def parse_pe(
    data: bytes, entropy_threshold: float = 7.0
) -> Tuple[Dict[str, Any], List[SectionInfo], List[ImportEntry], List[str], List[str]]:
    """Parse a Windows PE32/PE32+ binary from raw bytes.

    Returns (meta_updates, sections, imports, exports, warnings).
    """
    warnings: List[str] = []
    meta: Dict[str, Any] = {}
    sections: List[SectionInfo] = []
    imports: List[ImportEntry] = []
    exports: List[str] = []

    if len(data) < 64 or data[:2] != b"MZ":
        warnings.append("File does not start with valid MZ DOS header.")
        return meta, sections, imports, exports, warnings

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        warnings.append(f"Invalid or out-of-bounds PE signature at e_lfanew=0x{e_lfanew:x}.")
        return meta, sections, imports, exports, warnings

    coff_off = e_lfanew + 4
    (
        machine,
        num_sections,
        timestamp,
        _ptr_sym,
        _num_sym,
        opt_hdr_size,
        characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, coff_off)

    arch_name, arch_bits = PE_MACHINES.get(machine, (f"Unknown (0x{machine:04x})", 0))
    meta["architecture"] = arch_name
    meta["bits"] = arch_bits
    meta["endianness"] = "little"

    if timestamp:
        try:
            dt = datetime.datetime.fromtimestamp(timestamp, tz=datetime.timezone.utc)
            meta["compile_timestamp"] = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            meta["compile_timestamp"] = f"Invalid (0x{timestamp:08x})"
    else:
        meta["compile_timestamp"] = "0 (Timestamp wiped/zeroed)"

    opt_off = coff_off + 20
    is_pe32_plus = False
    data_dirs: List[Tuple[int, int]] = []

    if opt_hdr_size >= 24 and opt_off + opt_hdr_size <= len(data):
        magic = struct.unpack_from("<H", data, opt_off)[0]
        if magic == 0x10B:
            is_pe32_plus = False
            meta["bits"] = 32
        elif magic == 0x20B:
            is_pe32_plus = True
            meta["bits"] = 64
        else:
            warnings.append(f"Unrecognized PE Optional Header magic: 0x{magic:04x}.")

        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        meta["entry_point"] = f"0x{entry_rva:08x}"

        if is_pe32_plus and opt_off + 112 <= len(data):
            subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
            num_rva_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
            dd_off = opt_off + 112
        elif not is_pe32_plus and opt_off + 96 <= len(data):
            subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
            num_rva_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]
            dd_off = opt_off + 96
        else:
            subsystem, dll_chars, num_rva_sizes, dd_off = 0, 0, 0, 0

        meta["subsystem"] = PE_SUBSYSTEMS.get(subsystem, f"Unknown ({subsystem})")
        meta["security_features"] = {
            "ASLR (DYNAMIC_BASE)": bool(dll_chars & 0x0040),
            "High-Entropy ASLR": bool(dll_chars & 0x0020),
            "DEP / NX (NX_COMPAT)": bool(dll_chars & 0x0100),
            "Control Flow Guard (CFG)": bool(dll_chars & 0x4000),
            "No SEH": bool(dll_chars & 0x0400),
            "DLL": bool(characteristics & 0x2000),
        }

        if dd_off:
            max_dd = min(num_rva_sizes, 16)
            for idx in range(max_dd):
                pos = dd_off + idx * 8
                if pos + 8 <= len(data):
                    rva, size = struct.unpack_from("<II", data, pos)
                    data_dirs.append((rva, size))
    else:
        warnings.append("Optional header missing or truncated.")

    sec_table_off = opt_off + opt_hdr_size
    sections_raw: List[Dict[str, int]] = []
    max_raw_end = 0

    for i in range(min(num_sections, 96)):
        soff = sec_table_off + i * 40
        if soff + 40 > len(data):
            warnings.append(f"Section table truncated at section index {i}.")
            break
        raw_name = data[soff : soff + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace") or f"sec_{i}"
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, soff + 8)
        s_chars = struct.unpack_from("<I", data, soff + 36)[0]

        perms = ""
        perms += "R" if (s_chars & IMAGE_SCN_MEM_READ) else "-"
        perms += "W" if (s_chars & IMAGE_SCN_MEM_WRITE) else "-"
        perms += "X" if (s_chars & IMAGE_SCN_MEM_EXECUTE) else "-"

        sec_end = min(len(data), roff + rsize)
        sec_bytes = data[roff:sec_end] if roff < len(data) and rsize > 0 else b""
        ent = shannon_entropy(sec_bytes)
        is_high_ent, pack_inds = evaluate_section_packing(
            name=name,
            entropy=ent,
            raw_size=rsize,
            virtual_size=vsize,
            permissions=perms,
            entropy_threshold=entropy_threshold,
        )

        sections.append(
            SectionInfo(
                name=name,
                virtual_address=f"0x{va:08x}",
                virtual_size=vsize,
                raw_offset=roff,
                raw_size=rsize,
                entropy=ent,
                permissions=perms,
                is_high_entropy=is_high_ent,
                is_wx=("W" in perms and "X" in perms),
                packing_indicators=pack_inds,
            )
        )
        sections_raw.append({"va": va, "vsize": vsize, "rsize": rsize, "roff": roff})
        if roff + rsize > max_raw_end:
            max_raw_end = roff + rsize

    if max_raw_end > 0 and len(data) > max_raw_end:
        meta["overlay_size"] = len(data) - max_raw_end

    # Parse Import Directory Table (Data Directory index 1)
    if len(data_dirs) > 1 and data_dirs[1][0] != 0:
        imp_rva = data_dirs[1][0]
        imp_off = _rva_to_offset(imp_rva, sections_raw)
        if imp_off is not None:
            desc_off = imp_off
            thunk_size = 8 if is_pe32_plus else 4
            thunk_fmt = "<Q" if is_pe32_plus else "<I"
            ordinal_flag = (1 << 63) if is_pe32_plus else (1 << 31)

            for _ in range(512):
                if desc_off + 20 > len(data):
                    break
                orig_first_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from(
                    "<IIIII", data, desc_off
                )
                desc_off += 20
                if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                    break

                dll_off = _rva_to_offset(name_rva, sections_raw)
                dll_name = _read_cstring(data, dll_off) if dll_off is not None else "unknown.dll"
                if not dll_name:
                    continue

                thunk_rva = orig_first_thunk if orig_first_thunk != 0 else first_thunk
                thunk_off = _rva_to_offset(thunk_rva, sections_raw)
                funcs: List[str] = []

                if thunk_off is not None:
                    cur = thunk_off
                    for _ in range(4096):
                        if cur + thunk_size > len(data):
                            break
                        val = struct.unpack_from(thunk_fmt, data, cur)[0]
                        cur += thunk_size
                        if val == 0:
                            break
                        if val & ordinal_flag:
                            funcs.append(f"ord{val & 0xFFFF}")
                        else:
                            hint_off = _rva_to_offset(val & 0x7FFFFFFF, sections_raw)
                            if hint_off is not None and hint_off + 2 < len(data):
                                fn = _read_cstring(data, hint_off + 2)
                                if fn:
                                    funcs.append(fn)
                imports.append(ImportEntry(library=dll_name, functions=funcs))

    # Parse Export Directory Table (Data Directory index 0)
    if len(data_dirs) > 0 and data_dirs[0][0] != 0:
        exp_off = _rva_to_offset(data_dirs[0][0], sections_raw)
        if exp_off is not None and exp_off + 40 <= len(data):
            num_names = struct.unpack_from("<I", data, exp_off + 24)[0]
            addr_of_names_rva = struct.unpack_from("<I", data, exp_off + 32)[0]
            names_off = _rva_to_offset(addr_of_names_rva, sections_raw)
            if names_off is not None:
                for i in range(min(num_names, 512)):
                    pos = names_off + i * 4
                    if pos + 4 > len(data):
                        break
                    fn_rva = struct.unpack_from("<I", data, pos)[0]
                    fn_off = _rva_to_offset(fn_rva, sections_raw)
                    if fn_off is not None:
                        fn_name = _read_cstring(data, fn_off)
                        if fn_name:
                            exports.append(fn_name)

    meta["imphash"] = _compute_imphash(imports)
    return meta, sections, imports, exports, warnings
