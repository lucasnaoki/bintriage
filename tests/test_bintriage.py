"""Unit and integration tests for bintriage (PE, ELF, entropy, IOCs, YARA, JSON/HTML)."""

from __future__ import annotations

import json
import os
import random
import struct
import tempfile
import unittest
from pathlib import Path

from bintriage.analyzer import analyze_binary
from bintriage.cli import main as cli_main
from bintriage.entropy import shannon_entropy
from bintriage.ioc_extractor import extract_iocs
from bintriage.reporter import render_html_report, report_to_json
from bintriage.yara_engine import run_yara_rules


def build_synthetic_pe(packed_suspicious: bool = True) -> bytes:
    """Build a valid minimal PE32+ (x86_64) binary in memory for safe static testing."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    num_sections = 3
    opt_hdr_size = 240
    coff = struct.pack(
        "<HHIIIHH",
        0x8664,
        num_sections,
        1732900000,
        0,
        0,
        opt_hdr_size,
        0x0022,
    )

    opt = bytearray(opt_hdr_size)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<H", opt, 68, 3)
    dll_chars = 0x0100 if not packed_suspicious else 0x0000
    struct.pack_into("<H", opt, 70, dll_chars)
    struct.pack_into("<I", opt, 108, 16)
    struct.pack_into("<II", opt, 120, 0x2000, 0x200)

    rng = random.Random(42)
    if packed_suspicious:
        sec1_name = b"UPX1\x00\x00\x00\x00"
        sec1_data = bytes(rng.getrandbits(8) for _ in range(4096))
        sec1_chars = 0xE0000020
    else:
        sec1_name = b".text\x00\x00\x00"
        sec1_data = (b"\x90\x90\xC3\x48\x89\xE5" * 100).ljust(1024, b"\x00")
        sec1_chars = 0x60000020

    idata = bytearray(0x600)
    dll1_name_rva = 0x2000 + 0x100
    dll1_thunks_rva = 0x2000 + 0x140
    dll2_name_rva = 0x2000 + 0x120
    dll2_thunks_rva = 0x2000 + 0x180

    struct.pack_into("<IIIII", idata, 0, dll1_thunks_rva, 0, 0, dll1_name_rva, dll1_thunks_rva)
    if packed_suspicious:
        struct.pack_into("<IIIII", idata, 20, dll2_thunks_rva, 0, 0, dll2_name_rva, dll2_thunks_rva)

    idata[0x100 : 0x100 + 13] = b"KERNEL32.dll\x00"
    idata[0x120 : 0x120 + 12] = b"WININET.dll\x00"

    def _put_hint_name(buf: bytearray, off: int, name: str) -> int:
        buf[off : off + 2] = b"\x00\x00"
        raw = name.encode("ascii") + b"\x00"
        buf[off + 2 : off + 2 + len(raw)] = raw
        return 0x2000 + off

    if packed_suspicious:
        rva_va = _put_hint_name(idata, 0x200, "VirtualAllocEx")
        rva_wp = _put_hint_name(idata, 0x220, "WriteProcessMemory")
        rva_ct = _put_hint_name(idata, 0x240, "CreateRemoteThread")
        rva_db = _put_hint_name(idata, 0x260, "IsDebuggerPresent")
        struct.pack_into("<QQQQQ", idata, 0x140, rva_va, rva_wp, rva_ct, rva_db, 0)

        rva_io = _put_hint_name(idata, 0x280, "InternetOpenA")
        rva_hs = _put_hint_name(idata, 0x2A0, "HttpSendRequestA")
        struct.pack_into("<QQQ", idata, 0x180, rva_io, rva_hs, 0)
    else:
        rva_ep = _put_hint_name(idata, 0x200, "ExitProcess")
        rva_gs = _put_hint_name(idata, 0x220, "GetStdHandle")
        struct.pack_into("<QQQ", idata, 0x140, rva_ep, rva_gs, 0)

    if packed_suspicious:
        rdata_raw = (
            b"UPX!\x00"
            b"https://c2-staging.example.net/dropper/payload.bin\x00"
            b"http://93.184.216.34:8080/beacon\x00"
            b"192.168.1.50\x00"
            b"powershell.exe -nop -w hidden -enc SQBFAFgA\x00"
            b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
        ).ljust(0x400, b"\x00")
    else:
        rdata_raw = b"Hello world benign binary\x00".ljust(0x400, b"\x00")

    sec1_off = 0x200
    sec2_off = sec1_off + len(sec1_data)
    sec3_off = sec2_off + len(idata)

    def _sec_hdr(name: bytes, vsize: int, va: int, rsize: int, roff: int, chars: int) -> bytes:
        return name[:8].ljust(8, b"\x00") + struct.pack("<IIIIIIHHI", vsize, va, rsize, roff, 0, 0, 0, 0, chars)

    sh1 = _sec_hdr(sec1_name, len(sec1_data), 0x1000, len(sec1_data), sec1_off, sec1_chars)
    sh2 = _sec_hdr(b".idata", len(idata), 0x2000, len(idata), sec2_off, 0x40000040)
    sh3 = _sec_hdr(b".rdata", len(rdata_raw), 0x3000, len(rdata_raw), sec3_off, 0x40000040)

    headers = bytes(dos) + pe_sig + coff + bytes(opt) + sh1 + sh2 + sh3
    headers = headers.ljust(sec1_off, b"\x00")
    return headers + sec1_data + bytes(idata) + rdata_raw


class TestBinTriage(unittest.TestCase):
    def test_shannon_entropy_bounds(self) -> None:
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"\x00" * 1024), 0.0)
        self.assertAlmostEqual(shannon_entropy(bytes(range(256)) * 4), 8.0, places=3)

    def test_packed_suspicious_pe_detection(self) -> None:
        pe_bytes = build_synthetic_pe(packed_suspicious=True)
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "suspicious_sample.exe"
            sample.write_bytes(pe_bytes)

            report = analyze_binary(str(sample))
            self.assertEqual(report.metadata.file_format, "PE")
            self.assertEqual(report.metadata.bits, 64)
            self.assertTrue(report.risk.likely_packed)
            self.assertGreaterEqual(report.risk.score, 75)
            self.assertEqual(report.risk.verdict, "CRITICAL")

            upx_sec = next(s for s in report.sections if s.name == "UPX1")
            self.assertTrue(upx_sec.is_high_entropy)
            self.assertTrue(upx_sec.is_wx)
            self.assertGreater(upx_sec.entropy, 7.5)

            flagged_fns = {f.function for f in report.suspicious_imports}
            self.assertIn("VirtualAllocEx", flagged_fns)
            self.assertIn("WriteProcessMemory", flagged_fns)
            self.assertIn("CreateRemoteThread", flagged_fns)
            self.assertIn("InternetOpenA", flagged_fns)
            self.assertIsNotNone(report.metadata.imphash)

            self.assertIn("https://c2-staging.example.net/dropper/payload.bin", report.iocs.urls)
            self.assertIn("93.184.216.34", report.iocs.public_ips)
            self.assertIn("192.168.1.50", report.iocs.private_ips)
            self.assertIn("c2-staging.example.net", report.iocs.domains)

            matched_rules = {ym.rule for ym in report.yara_matches}
            self.assertIn("Packer_UPX_Signature", matched_rules)
            self.assertIn("PE_Process_Injection_APIs", matched_rules)
            self.assertIn("Suspicious_PowerShell_Loader", matched_rules)

            parsed_json = json.loads(report_to_json(report))
            self.assertEqual(parsed_json["risk"]["verdict"], "CRITICAL")
            html_out = render_html_report(report)
            self.assertIn("Static Binary Triage Report", html_out)
            self.assertIn("VirtualAllocEx", html_out)
            self.assertIn("93.184.216.34", html_out)

    def test_benign_pe_low_risk(self) -> None:
        pe_bytes = build_synthetic_pe(packed_suspicious=False)
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "benign.exe"
            sample.write_bytes(pe_bytes)
            report = analyze_binary(str(sample))
            self.assertEqual(report.metadata.file_format, "PE")
            self.assertFalse(report.risk.likely_packed)
            self.assertEqual(report.risk.verdict, "LOW")
            self.assertEqual(len(report.suspicious_imports), 0)
            self.assertEqual(len(report.yara_matches), 0)

    def test_custom_yara_rule_via_cli(self) -> None:
        pe_bytes = build_synthetic_pe(packed_suspicious=True)
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "target.exe"
            sample.write_bytes(pe_bytes)
            custom_yar = Path(tmp) / "custom.yar"
            custom_yar.write_text(
                'rule Custom_Beacon_Check : custom {\n'
                '  meta:\n'
                '    severity = "HIGH"\n'
                '    description = "Matches custom beacon path"\n'
                '  strings:\n'
                '    $b = "/beacon" ascii\n'
                '    $hex = { 4D 5A ?? [1-4] 00 }\n'
                '  condition:\n'
                '    filesize < 1MB and all of them\n'
                '}\n',
                encoding="utf-8",
            )
            json_path = Path(tmp) / "out.json"
            html_path = Path(tmp) / "out.html"
            rc = cli_main([str(sample), "-r", str(custom_yar), "--json", str(json_path), "--html", str(html_path), "-q"])
            self.assertEqual(rc, 0)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            rule_names = {m["rule"] for m in data["yara_matches"]}
            self.assertIn("Custom_Beacon_Check", rule_names)
            self.assertTrue(html_path.is_file() and html_path.stat().st_size > 1000)

    def test_real_linux_elf_binary(self) -> None:
        elf_path = "/bin/ls"
        if not os.path.isfile(elf_path):
            self.skipTest("/bin/ls not present")
        report = analyze_binary(elf_path)
        self.assertEqual(report.metadata.file_format, "ELF")
        self.assertIn(report.metadata.bits, (32, 64))
        self.assertGreater(len(report.sections), 5)
        self.assertGreater(len(report.imports), 0)
        self.assertFalse(report.risk.likely_packed)

    def test_malformed_pe_and_elf_graceful_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_pe = Path(tmp) / "truncated.exe"
            bad_pe.write_bytes(b"MZ" + b"\x00" * 10)
            rep_pe = analyze_binary(str(bad_pe))
            self.assertEqual(rep_pe.metadata.file_format, "PE")
            self.assertGreater(len(rep_pe.warnings), 0)

            bad_elf = Path(tmp) / "truncated.elf"
            bad_elf.write_bytes(b"\x7fELF\x02\x01" + b"\x00" * 10)
            rep_elf = analyze_binary(str(bad_elf))
            self.assertEqual(rep_elf.metadata.file_format, "ELF")
            self.assertGreater(len(rep_elf.warnings), 0)

    def test_utf16le_wide_ioc_extraction(self) -> None:
        blob = "https://wide-c2.example.org/stage2".encode("utf-16le") + b"\x00\x00"
        iocs = extract_iocs(blob)
        self.assertIn("https://wide-c2.example.org/stage2", iocs.urls)
        self.assertIn("wide-c2.example.org", iocs.domains)

    def test_yara_quantifier_and_non_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            yar = Path(tmp) / "quant.yar"
            yar.write_text(
                'rule Quantifier_Test {\n'
                '  strings:\n'
                '    $s1 = "alpha"\n'
                '    $s2 = "beta"\n'
                '    $s3 = "gamma"\n'
                '  condition:\n'
                '    2 of ($s*)\n'
                '}\n',
                encoding="utf-8",
            )
            hits_yes, _ = run_yara_rules(b"xx alpha yy gamma zz", [str(yar)])
            self.assertEqual(len(hits_yes), 1)
            hits_no, _ = run_yara_rules(b"xx alpha only zz", [str(yar)])
            self.assertEqual(len(hits_no), 0)

    def test_cli_missing_target_returns_nonzero(self) -> None:
        rc = cli_main(["/nonexistent/path/does_not_exist.bin", "-q"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
