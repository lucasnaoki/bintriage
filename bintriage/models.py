"""Data models for static binary triage reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class FileMetadata:
    filename: str
    filepath: str
    file_size: int
    file_format: str  # "PE", "ELF", or "UNKNOWN"
    architecture: str = "Unknown"
    bits: int = 0
    endianness: str = "little"
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    imphash: str | None = None
    entry_point: str | None = None
    compile_timestamp: str | None = None
    subsystem: str | None = None
    security_features: dict[str, Any] = field(default_factory=dict)
    overlay_size: int = 0
    overall_entropy: float = 0.0

@dataclass
class SectionInfo:
    name: str
    virtual_address: str
    virtual_size: int
    raw_offset: int
    raw_size: int
    entropy: float
    permissions: str
    is_high_entropy: bool = False
    is_wx: bool = False
    packing_indicators: list[str] = field(default_factory=list)

@dataclass
class ImportEntry:
    library: str
    functions: list[str] = field(default_factory=list)

@dataclass
class SuspiciousImportFinding:
    library: str
    function: str
    category: str
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    mitre_technique: str
    description: str

@dataclass
class IOCReport:
    urls: list[str] = field(default_factory=list)
    public_ips: list[str] = field(default_factory=list)
    private_ips: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    suspicious_strings: list[dict[str, str]] = field(default_factory=list)
    total_strings_extracted: int = 0

@dataclass
class YaraStringMatch:
    identifier: str
    offset: int
    matched_data: str

@dataclass
class YaraMatch:
    rule: str
    namespace: str
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    strings: list[YaraStringMatch] = field(default_factory=list)
    engine: str = "builtin"

@dataclass
class RiskReason:
    category: str
    severity: str
    points: int
    detail: str

@dataclass
class RiskAssessment:
    score: int  # 0 to 100
    verdict: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    likely_packed: bool
    packing_reasons: list[str] = field(default_factory=list)
    reasons: list[RiskReason] = field(default_factory=list)

@dataclass
class TriageReport:
    tool_version: str
    analyzed_at_utc: str
    metadata: FileMetadata
    sections: list[SectionInfo] = field(default_factory=list)
    imports: list[ImportEntry] = field(default_factory=list)
    exports: list[str] = field(default_factory=list)
    suspicious_imports: list[SuspiciousImportFinding] = field(default_factory=list)
    iocs: IOCReport = field(default_factory=IOCReport)
    yara_matches: list[YaraMatch] = field(default_factory=list)
    risk: RiskAssessment = field(
        default_factory=lambda: RiskAssessment(score=0, verdict="LOW", likely_packed=False)
    )
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
