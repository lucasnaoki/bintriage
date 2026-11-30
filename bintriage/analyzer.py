"""Core static binary triage orchestrator and risk scoring engine."""

from __future__ import annotations

import datetime
import hashlib
from pathlib import Path
from typing import List, Optional

from .elf_parser import parse_elf
from .entropy import shannon_entropy
from .imports_analyzer import analyze_imports
from .ioc_extractor import extract_iocs
from .models import (
    FileMetadata,
    ImportEntry,
    RiskAssessment,
    RiskReason,
    SectionInfo,
    TriageReport,
)
from .pe_parser import parse_pe
from .yara_engine import get_default_ruleset_path, run_yara_rules


def _detect_format(data: bytes) -> str:
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        return "ELF"
    if len(data) >= 2 and data[:2] == b"MZ":
        return "PE"
    return "UNKNOWN"


def _compute_risk(
    metadata: FileMetadata,
    sections: List[SectionInfo],
    suspicious_imports,
    iocs,
    yara_matches,
) -> RiskAssessment:
    score = 0
    reasons: List[RiskReason] = []
    packing_reasons: List[str] = []

    # 1. Packing & entropy heuristics
    high_ent_secs = [s for s in sections if s.is_high_entropy]
    wx_secs = [s for s in sections if s.is_wx]
    packer_named_secs = [
        s for s in sections if any("Known packer section" in ind for ind in s.packing_indicators)
    ]

    if packer_named_secs:
        names = ", ".join(s.name for s in packer_named_secs)
        packing_reasons.append(f"Known packer section name(s): {names}")
        score += 25
        reasons.append(RiskReason("Packing", "HIGH", 25, f"Known packer section(s) detected: {names}"))

    if high_ent_secs:
        max_ent = max(s.entropy for s in high_ent_secs)
        sec_list = ", ".join(f"{s.name} ({s.entropy:.2f})" for s in high_ent_secs[:4])
        packing_reasons.append(f"High-entropy section(s): {sec_list}")
        pts = 20 if max_ent >= 7.5 else 12
        sev = "HIGH" if max_ent >= 7.5 else "MEDIUM"
        score += pts
        reasons.append(RiskReason("Entropy", sev, pts, f"High-entropy section(s) flagged: {sec_list}"))

    if wx_secs:
        names = ", ".join(s.name for s in wx_secs)
        packing_reasons.append(f"Writable + Executable (W+X) section(s): {names}")
        score += 15
        reasons.append(RiskReason("Memory Protections", "HIGH", 15, f"W+X section(s) detected: {names}"))

    if metadata.overall_entropy >= 7.2 and not high_ent_secs:
        packing_reasons.append(f"Overall file entropy is high ({metadata.overall_entropy:.2f}/8.00)")
        score += 12
        reasons.append(
            RiskReason("Entropy", "MEDIUM", 12, f"High overall binary entropy ({metadata.overall_entropy:.2f}/8.00)")
        )

    likely_packed = bool(packer_named_secs or high_ent_secs or metadata.overall_entropy >= 7.2)

    # 2. Suspicious API imports
    crit_imps = [f for f in suspicious_imports if f.severity == "CRITICAL"]
    high_imps = [f for f in suspicious_imports if f.severity == "HIGH"]
    med_imps = [f for f in suspicious_imports if f.severity == "MEDIUM"]

    if crit_imps:
        pts = min(35, len(crit_imps) * 12)
        fn_list = ", ".join(f.function for f in crit_imps[:5])
        score += pts
        reasons.append(
            RiskReason("Suspicious Imports", "CRITICAL", pts, f"{len(crit_imps)} critical API(s): {fn_list}")
        )
    if high_imps:
        pts = min(20, len(high_imps) * 5)
        fn_list = ", ".join(f.function for f in high_imps[:5])
        score += pts
        reasons.append(
            RiskReason("Suspicious Imports", "HIGH", pts, f"{len(high_imps)} high-risk API(s): {fn_list}")
        )
    if med_imps and not crit_imps:
        pts = min(10, len(med_imps) * 2)
        score += pts
        reasons.append(
            RiskReason("Suspicious Imports", "MEDIUM", pts, f"{len(med_imps)} medium-risk API(s) imported")
        )

    # 3. IOCs (URLs, Public IPs, Suspicious strings)
    if iocs.urls:
        pts = min(15, 5 + len(iocs.urls) * 2)
        score += pts
        reasons.append(RiskReason("Network IOCs", "MEDIUM", pts, f"{len(iocs.urls)} embedded URL(s) extracted"))
    if iocs.public_ips:
        pts = min(15, 6 + len(iocs.public_ips) * 3)
        score += pts
        reasons.append(
            RiskReason("Network IOCs", "HIGH", pts, f"{len(iocs.public_ips)} public IPv4 address(es) extracted")
        )
    if iocs.suspicious_strings:
        pts = min(15, len(iocs.suspicious_strings) * 4)
        score += pts
        reasons.append(
            RiskReason(
                "Suspicious Strings",
                "MEDIUM",
                pts,
                f"{len(iocs.suspicious_strings)} suspicious command/artifact string(s) found",
            )
        )

    # 4. YARA Matches
    if yara_matches:
        yara_pts = 0
        for ym in yara_matches:
            sev = str(ym.meta.get("severity", "HIGH")).upper()
            yara_pts += {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 10, "LOW": 5}.get(sev, 12)
        yara_pts = min(40, yara_pts)
        rule_names = ", ".join(ym.rule for ym in yara_matches[:5])
        score += yara_pts
        reasons.append(
            RiskReason(
                "YARA Detections",
                "CRITICAL" if yara_pts >= 25 else "HIGH",
                yara_pts,
                f"{len(yara_matches)} YARA rule(s) matched: {rule_names}",
            )
        )

    score = min(100, score)
    if score >= 75:
        verdict = "CRITICAL"
    elif score >= 45:
        verdict = "HIGH"
    elif score >= 20:
        verdict = "MEDIUM"
    else:
        verdict = "LOW"

    return RiskAssessment(
        score=score,
        verdict=verdict,
        likely_packed=likely_packed,
        packing_reasons=packing_reasons,
        reasons=reasons,
    )


def analyze_binary(
    filepath: str,
    rule_paths: Optional[List[str]] = None,
    use_default_rules: bool = True,
    entropy_threshold: float = 7.0,
    min_string_len: int = 5,
) -> TriageReport:
    """Perform complete read-only static triage of a PE or ELF binary."""
    path = Path(filepath).resolve()
    data = path.read_bytes()

    file_format = _detect_format(data)
    metadata = FileMetadata(
        filename=path.name,
        filepath=str(path),
        file_size=len(data),
        file_format=file_format,
        md5=hashlib.md5(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        overall_entropy=shannon_entropy(data),
    )

    sections: List[SectionInfo] = []
    imports: List[ImportEntry] = []
    exports: List[str] = []
    warnings: List[str] = []

    if file_format == "PE":
        meta_upd, sections, imports, exports, parse_warn = parse_pe(data, entropy_threshold=entropy_threshold)
        warnings.extend(parse_warn)
        for k, v in meta_upd.items():
            if hasattr(metadata, k):
                setattr(metadata, k, v)
    elif file_format == "ELF":
        meta_upd, sections, imports, exports, parse_warn = parse_elf(data, entropy_threshold=entropy_threshold)
        warnings.extend(parse_warn)
        for k, v in meta_upd.items():
            if hasattr(metadata, k):
                setattr(metadata, k, v)
    else:
        warnings.append("Unrecognized binary format (expected Windows PE 'MZ' or Linux ELF '\\x7fELF'). Running generic entropy, IOC, and YARA scans.")

    suspicious_imports = analyze_imports(imports)
    iocs = extract_iocs(data, min_string_len=min_string_len)

    all_rules: List[str] = []
    if use_default_rules:
        default_rule = get_default_ruleset_path()
        if default_rule:
            all_rules.append(default_rule)
    if rule_paths:
        all_rules.extend(rule_paths)

    yara_matches, yara_warn = run_yara_rules(data, all_rules)
    warnings.extend(yara_warn)

    risk = _compute_risk(metadata, sections, suspicious_imports, iocs, yara_matches)

    from . import __version__

    return TriageReport(
        tool_version=__version__,
        analyzed_at_utc=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        metadata=metadata,
        sections=sections,
        imports=imports,
        exports=exports,
        suspicious_imports=suspicious_imports,
        iocs=iocs,
        yara_matches=yara_matches,
        risk=risk,
        warnings=warnings,
    )
