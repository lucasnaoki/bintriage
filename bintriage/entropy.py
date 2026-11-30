"""Shannon entropy calculation and packing detection heuristics."""

from __future__ import annotations

import math
from typing import List, Tuple

KNOWN_PACKER_SECTIONS = {
    "upx0": "UPX packer section",
    "upx1": "UPX packer section",
    "upx2": "UPX packer section",
    ".upx": "UPX packer section",
    ".aspack": "ASPack packer section",
    ".adata": "ASPack data section",
    ".vmp0": "VMProtect section",
    ".vmp1": "VMProtect section",
    ".vmp2": "VMProtect section",
    ".themida": "Themida/WinLicense packer section",
    ".winlice": "WinLicense packer section",
    ".mpress1": "MPRESS packer section",
    ".mpress2": "MPRESS packer section",
    ".petite": "Petite packer section",
    ".nsp0": "NsPack packer section",
    ".nsp1": "NsPack packer section",
    ".packed": "Generic packed section name",
    ".enigma1": "Enigma Protector section",
    ".enigma2": "Enigma Protector section",
    "mew": "MEW packer section",
    ".pebundle": "PEBundle section",
    ".rlpack": "RLPack section",
}


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (range 0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def evaluate_section_packing(
    name: str,
    entropy: float,
    raw_size: int,
    virtual_size: int,
    permissions: str,
    entropy_threshold: float = 7.0,
) -> Tuple[bool, List[str]]:
    """Evaluate packing indicators for a single binary section."""
    indicators: List[str] = []
    clean_name = name.strip().lower()

    if clean_name in KNOWN_PACKER_SECTIONS:
        indicators.append(f"Known packer section name '{name}' ({KNOWN_PACKER_SECTIONS[clean_name]})")

    is_high_entropy = entropy >= entropy_threshold
    if is_high_entropy:
        if entropy >= 7.5:
            indicators.append(f"Very high entropy ({entropy:.2f}/8.00) — strong compression/encryption signal")
        else:
            indicators.append(f"High entropy ({entropy:.2f}/8.00 >= {entropy_threshold:.2f} threshold)")

    if virtual_size > 0 and raw_size == 0 and "X" in permissions:
        indicators.append(
            f"Executable section with 0 raw bytes and {virtual_size} virtual bytes (runtime unpacking stub)"
        )
    elif raw_size > 0 and virtual_size >= 4096 and (virtual_size / raw_size) >= 3.0 and "X" in permissions:
        ratio = virtual_size / raw_size
        indicators.append(
            f"Large virtual-to-raw expansion ratio ({ratio:.1f}x) in executable section"
        )

    if "W" in permissions and "X" in permissions:
        indicators.append("Section is both Writable and Executable (W+X / self-modifying code risk)")

    return is_high_entropy, indicators
