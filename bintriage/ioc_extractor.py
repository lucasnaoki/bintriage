"""Static string extraction and IOC (URL, IP, domain, suspicious command) parser."""

from __future__ import annotations

import ipaddress
import re

from .models import IOCReport

URL_RE = re.compile(
    r"(?:https?|ftp|wss?)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,256}",
    re.IGNORECASE,
)

IPV4_RE = re.compile(
    r"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![0-9.])"
)

IPV6_RE = re.compile(
    r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])"
)

DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|tk|ml|ga|cf|pw|cc|info|biz|onion|gov|edu|mil|co|uk|de|br|fr|jp|su|me|tv|app|dev|cloud|site|online)\b",
    re.IGNORECASE,
)

EXCLUDED_EXTENSIONS = (
    ".dll", ".exe", ".sys", ".ocx", ".pdb", ".so", ".lib", ".obj",
    ".cpp", ".hpp", ".xml", ".json", ".txt", ".log", ".ini", ".cfg",
)

SUSPICIOUS_PATTERNS = [
    ("PowerShell Encoded/Hidden", re.compile(r"powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|-w\s+hidden|-nop)", re.IGNORECASE)),
    ("Command Shell", re.compile(r"(?:cmd\.exe\s*/c|/bin/(?:ba)?sh\s+-c|/bin/sh\b)", re.IGNORECASE)),
    ("Windows Registry Run Key", re.compile(r"(?:Software\\Microsoft\\Windows\\CurrentVersion\\Run|HKLM\\|HKCU\\)", re.IGNORECASE)),
    ("Shadow Copy Deletion", re.compile(r"(?:vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete)", re.IGNORECASE)),
    ("Debugger/VM Artifact", re.compile(r"(?:VBOX|VMWARE|QEMU|Sandboxie|SbieDll\.dll|dbghelp\.dll)", re.IGNORECASE)),
    ("Reverse Shell / Socket Cmd", re.compile(r"(?:/dev/tcp/|nc\s+-e|bash\s+-i\s+>&)", re.IGNORECASE)),
    ("Cron / Systemd Persistence", re.compile(r"(?:/etc/crontab|/etc/systemd/system/|/etc/rc\.local)", re.IGNORECASE)),
    ("Credential File Reference", re.compile(r"(?:/etc/shadow|/etc/passwd|Login Data|lsass\.exe|SAM\\Domains)", re.IGNORECASE)),
]

def extract_strings(data: bytes, min_length: int = 5) -> list[str]:
    """Extract printable ASCII and UTF-16LE strings from raw binary bytes."""
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)

    results: list[str] = []
    seen: set[str] = set()

    for m in ascii_re.finditer(data):
        s = m.group().decode("ascii", errors="ignore")
        if s not in seen:
            seen.add(s)
            results.append(s)

    for m in utf16_re.finditer(data):
        s = m.group().decode("utf-16le", errors="ignore")
        if s not in seen:
            seen.add(s)
            results.append(s)

    return results

def extract_iocs(data: bytes, min_string_len: int = 5) -> IOCReport:
    """Extract URLs, IPv4/IPv6 addresses, domains, and suspicious strings."""
    strings = extract_strings(data, min_length=min_string_len)

    urls: set[str] = set()
    public_ips: set[str] = set()
    private_ips: set[str] = set()
    ipv6s: set[str] = set()
    domains: set[str] = set()
    suspicious: list[dict[str, str]] = []
    seen_susp: set[str] = set()

    for s in strings:
        for u in URL_RE.findall(s):
            cleaned = u.rstrip(".,;'\")>]")
            urls.add(cleaned)

        for ip_str in IPV4_RE.findall(s):
            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
            except ValueError:
                continue
            # Filter common false-positive version numbers like 0.0.0.0 or 1.0.0.0
            if ip_obj.is_unspecified or ip_str.startswith("0."):
                continue
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
                private_ips.add(ip_str)
            else:
                public_ips.add(ip_str)

        for ip6_str in IPV6_RE.findall(s):
            if "::" not in ip6_str and ip6_str.count(":") < 3:
                continue
            try:
                ip6_obj = ipaddress.IPv6Address(ip6_str)
                if not ip6_obj.is_unspecified and str(ip6_obj) != "::1":
                    ipv6s.add(str(ip6_obj))
            except ValueError:
                continue

        for dom in DOMAIN_RE.findall(s):
            low = dom.lower()
            if not low.endswith(EXCLUDED_EXTENSIONS):
                domains.add(low)

        for label, pattern in SUSPICIOUS_PATTERNS:
            if pattern.search(s):
                snippet = s[:180]
                key = f"{label}:{snippet}"
                if key not in seen_susp and len(suspicious) < 100:
                    seen_susp.add(key)
                    suspicious.append({"category": label, "value": snippet})

    return IOCReport(
        urls=sorted(urls)[:200],
        public_ips=sorted(public_ips)[:200],
        private_ips=sorted(private_ips)[:100],
        ipv6_addresses=sorted(ipv6s)[:50],
        domains=sorted(domains)[:200],
        suspicious_strings=suspicious,
        total_strings_extracted=len(strings),
    )
