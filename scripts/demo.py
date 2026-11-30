"""One-command demo script: builds a safe synthetic packed PE sample and runs bintriage."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bintriage.cli import main as cli_main  # noqa: E402
from tests.test_bintriage import build_synthetic_pe  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Run bintriage on a safe synthetic packed PE sample.")
    parser.add_argument("--out-dir", default="output", help="Directory for generated sample and reports.")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    sample_path = out_dir / "synthetic_packed_sample.exe"
    sample_path.write_bytes(build_synthetic_pe(packed_suspicious=True))

    json_out = out_dir / "demo_report.json"
    html_out = out_dir / "demo_report.html"

    print(f"[*] Generated safe synthetic PE fixture: {sample_path}")
    return cli_main([str(sample_path), "--json", str(json_out), "--html", str(html_out)])


if __name__ == "__main__":
    raise SystemExit(main())
