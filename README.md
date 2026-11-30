# bintriage — Static Binary Triage CLI

[![CI](https://github.com/<your-username>/bintriage/actions/workflows/ci.yml/badge.svg)](https://github.com/<your-username>/bintriage/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## Security Problem Solved

During incident response and SOC triage, analysts regularly encounter suspicious Windows PE (`.exe`, `.dll`) and Linux ELF executables recovered from phishing attachments, EDR quarantines, or compromised hosts. Detonating unknown binaries in a dynamic sandbox is slow, resource-intensive, and often defeated by sandbox-evasion checks—yet manual reverse engineering in Ghidra or IDA Pro does not scale for initial triage.

**`bintriage`** closes that gap by performing **fast, read-only static triage without ever executing the target binary**. In under a second, it surfaces:

- **Packing & obfuscation signals** via per-section Shannon entropy ($0.0\text{–}8.0$), known packer section names (`UPX0`/`UPX1`, `.vmp0`, `.aspack`, `.themida`), virtual-to-raw expansion ratios, and `W+X` memory permissions.
- **Suspicious API capabilities** across Windows PE import tables and Linux ELF dynamic symbols, mapped directly to **MITRE ATT&CK** techniques (process injection, hollowing, anti-debugging, persistence, C2 networking, credential access, and fileless `memfd_create`).
- **Actionable network & host IOCs** extracted from both ASCII and UTF-16LE strings (URLs, public vs. private IPv4/IPv6 addresses, filtered domains, registry keys, and shell commands).
- **Custom YARA rule detections** powered by a dual-backend engine (native `yara-python` when installed, with a zero-dependency built-in Python YARA fallback).
- **Explainable 0–100 risk scoring** exported to machine-readable **JSON** (for SIEM/SOAR ingestion) and standalone **HTML** triage reports.

---

## Architecture

```mermaid
flowchart LR
    A[Untrusted PE / ELF Binary<br/>Read-Only Bytes] --> B{Format Detector<br/>MZ / 0x7fELF}
    B -->|Windows PE32/PE32+| C[PE Parser<br/>Headers, Sections, IAT, Imphash]
    B -->|Linux ELF32/ELF64| D[ELF Parser<br/>Program/Section Headers, dynsym, Mitigations]
    C & D --> E[Shannon Entropy &<br/>Packing Heuristics]
    C & D --> F[Suspicious API Analyzer<br/>MITRE ATT&CK Mapping]
    A --> G[IOC Extractor<br/>ASCII/UTF-16LE URLs, IPs, Domains]
    A --> H[YARA Rule Engine<br/>yara-python / Built-in Fallback]
    E & F & G & H --> I[Explainable Risk Scorer<br/>0–100 Verdict]
    I --> J[CLI Summary]
    I --> K[JSON Report<br/>SIEM / SOAR]
    I --> L[HTML Report<br/>Zero-CDN Standalone]
```

---

## One-Command Setup & Quick Start

### Option 1: One-command local demo (`make run`)

Generates a safe, non-malicious synthetic packed PE32+ binary in `output/` and produces both JSON and HTML triage reports with zero external dependencies:

```bash
make run
```

### Option 2: One-command containerized run (`docker compose`)

```bash
docker compose up --build
```

Generated reports are written to `./output/demo_report.json` and `./output/demo_report.html`.

### Option 3: Run directly on any PE or ELF binary

```bash
# Linux / macOS
python3 -m bintriage /bin/ls --json report.json --html report.html

# Windows PowerShell
python -m bintriage C:\Windows\System32\notepad.exe --json report.json --html report.html

# With custom YARA rules
python3 -m bintriage suspicious.exe -r ./my_rules/ --json triage.json --html triage.html
```

Optional extras for native `yara-python` and styled terminal output:

```bash
pip install -e ".[yara,rich]"
```

---

## Sample Output

### CLI Triage Summary

```text
╭──────────────────────── bintriage Static Analysis ────────────────────────╮
│ synthetic_packed_sample.exe (PE x86_64 (AMD64), 7,168 bytes)              │
│ SHA-256: d598f7935df301a4956b0bb6f5032c191a24f4e714c37b4b75bc6b1d3cc4f111 │
│ Risk Score: 100/100 (CRITICAL) | Packed: YES | Entropy: 5.90/8.00         │
╰───────────────────────────────────────────────────────────────────────────╯
                       Sections
┏━━━━━━━━┳━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━┓
┃ Name   ┃ Perms ┃ Raw Size ┃ Entropy ┃ Flags         ┃
┡━━━━━━━━╇━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━┩
│ UPX1   │ RWX   │    4,096 │    7.96 │ HIGH_ENT, W+X │
│ .idata │ R--   │    1,536 │    0.91 │ -             │
│ .rdata │ R--   │    1,024 │    1.62 │ -             │
└────────┴───────┴──────────┴─────────┴───────────────┘
Suspicious Imports (6): CreateRemoteThread [CRITICAL], VirtualAllocEx [CRITICAL],
WriteProcessMemory [CRITICAL], IsDebuggerPresent [HIGH], HttpSendRequestA [HIGH],
InternetOpenA [HIGH]
YARA Matches (3): Packer_UPX_Signature, PE_Process_Injection_APIs, Suspicious_PowerShell_Loader
IOCs: 2 URL(s), 1 public IP(s), 1 domain(s)
```

### Standalone HTML Triage Report

![HTML Triage Report Preview](docs/assets/html_report_preview.png)

### JSON Output Snippet (SIEM / SOAR Ingestion)

```json
{
  "metadata": {
    "filename": "synthetic_packed_sample.exe",
    "file_format": "PE",
    "architecture": "x86_64 (AMD64)",
    "imphash": "8f2a9c4b1e7d...",
    "overall_entropy": 5.9
  },
  "risk": {
    "score": 100,
    "verdict": "CRITICAL",
    "likely_packed": true,
    "packing_reasons": [
      "Known packer section name(s): UPX1",
      "High-entropy section(s): UPX1 (7.96)",
      "Writable + Executable (W+X) section(s): UPX1"
    ]
  }
}
```

---

## Limitations & Next Steps

Static triage is a fast first-pass filter, not a complete replacement for dynamic analysis or reverse engineering. In a production SOC or automated pipeline, I would harden the following areas:

1. **False-Positive Edge Cases**:
   - Legitimate installers, Go/Rust binaries, PyInstaller bundles, and game anti-cheat drivers often contain high-entropy compressed resources or dual-use APIs (`VirtualAlloc`, `IsDebuggerPresent`, `LoadLibraryA`).
   - *Next step*: Integrate **Authenticode / ELF signature verification** and known-good hash allowlists (e.g., NSRL) to suppress noise on signed vendor binaries, and tune entropy thresholds per section type (ignoring `.rsrc` media assets unless paired with anomalous entry points).
2. **Static Evasion & Obfuscation**:
   - Adversaries bypass import tables via **API hashing**, `GetProcAddress` loops, indirect syscalls, or intentional PE header malformations (overlapping sections, non-standard alignments).
   - *Next step*: Add disassembly-assisted heuristic checks (e.g., `capstone` entry-point stub inspection), TLS callback / Rich Header parsing, and fuzzy hashing (`ssdeep`/`TLSH`) for family clustering.
3. **YARA Engine Parity**:
   - The zero-dependency pure-Python YARA fallback intentionally supports the most common triage constructs (ASCII/wide/nocase/fullword strings, hex wildcards/jumps, regexes, `uint16`/`uint32`, `filesize`, quantifiers) but does not implement YARA modules (`pe.*`, `elf.*`, `math.*`) or complex loops.
   - *Next step*: Mandate native `yara-python` (`libyara`) in containerized production deployments and enforce per-rule scan timeouts to prevent ReDoS on pathological regex rules.
4. **Production Service Hardening (If Exposed as an API / Worker)**:
   - **Resource & Memory Isolation**: Enforce strict maximum file sizes (e.g., 50 MB), read streaming chunks rather than full `read_bytes()`, and execute parsers inside unprivileged, network-isolated containers (`--network=none`, read-only rootfs, seccomp/ulimit caps) to mitigate parser-level DoS on crafted binaries.
   - **Rate Limiting & Async Queueing**: Place binary submissions behind an authenticated API gateway with per-tenant rate limits and an async worker queue (e.g., Redis/Celery or SQS) so bursts of large samples cannot exhaust worker threads.
   - **Secrets Management**: If extending `bintriage` with external threat-intel enrichment (VirusTotal, AbuseCH, OTX), load API keys strictly from a secret manager (AWS Secrets Manager / Vault / GitHub Actions Secrets) rather than `.env` files, and never leak internal sample hashes to third-party APIs without explicit analyst opt-in.

---

## Testing & Continuous Integration

Run the full test suite and linter locally:

```bash
make test
make lint
```

Every push and pull request runs `.github/workflows/ci.yml` across **Python 3.9, 3.10, 3.11, and 3.12**, executing:
- `ruff` static linting and Python bytecode compilation checks
- Unit and integration tests covering synthetic packed/benign PE32+ binaries, real Linux ELF parsing, truncated/malformed header resilience, UTF-16LE IOC extraction, custom YARA hex/quantifier rules, and CLI exit codes
- End-to-end smoke testing of `scripts/demo.py` JSON and HTML report generation

---

## Project Layout

```text
bintriage/
├── .github/workflows/ci.yml   # GitHub Actions lint & test matrix (Python 3.9–3.12)
├── Dockerfile                 # Minimal Python 3.11 container image
├── docker-compose.yml         # One-command containerized demo
├── Makefile                   # make run / make test / make lint / make docker-run
├── pyproject.toml             # PEP 621 package metadata & console entry point
├── README.md                  # Documentation, architecture & trade-offs
├── bintriage/                 # Core zero-dependency triage package
├── docs/assets/               # Rendered HTML report screenshot
├── rules/default_triage.yar   # Bundled YARA detection rules
├── scripts/demo.py            # Safe synthetic binary demo runner
└── tests/test_bintriage.py    # Unit & integration test suite
```
