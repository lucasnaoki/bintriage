"""Data models for static binary triage reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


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
    imphash: Optional[str] = None
    entry_point: Optional[str] = None
    compile_timestamp: Optional[str] = None
    subsystem: Optional[str] = None
    security_features: Dict[str, Any] = field(default_factory=dict)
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
    packing_indicators: List[str] = field(default_factory=list)


@dataclass
class ImportEntry:
    library: str
    functions: List[str] = field(default_factory=list)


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
    urls: List[str] = field(default_factory=list)
    public_ips: List[str] = field(default_factory=list)
    private_ips: List[str] = field(default_factory=list)
    ipv6_addresses: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    suspicious_strings: List[Dict[str, str]] = field(default_factory=list)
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
    tags: List[str] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)
    strings: List[YaraStringMatch] = field(default_factory=list)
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
    packing_reasons: List[str] = field(default_factory=list)
    reasons: List[RiskReason] = field(default_factory=list)


@dataclass
class TriageReport:
    tool_version: str
    analyzed_at_utc: str
    metadata: FileMetadata
    sections: List[SectionInfo] = field(default_factory=list)
    imports: List[ImportEntry] = field(default_factory=list)
    exports: List[str] = field(default_factory=list)
    suspicious_imports: List[SuspiciousImportFinding] = field(default_factory=list)
    iocs: IOCReport = field(default_factory=IOCReport)
    yara_matches: List[YaraMatch] = field(default_factory=list)
    risk: RiskAssessment = field(
        default_factory=lambda: RiskAssessment(score=0, verdict="LOW", likely_packed=False)
    )
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
