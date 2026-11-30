"""JSON, HTML, and terminal reporters for static binary triage results."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import List

from .models import TriageReport


def report_to_json(report: TriageReport, indent: int = 2) -> str:
    """Serialize a TriageReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=indent)


def write_json_report(report: TriageReport, output_path: str) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(report_to_json(report), encoding="utf-8")
    return dest


def _esc(val: object) -> str:
    return html.escape(str(val) if val is not None else "")


def _sev_badge(sev: str) -> str:
    s = sev.upper()
    cls = {
        "CRITICAL": "badge-crit",
        "HIGH": "badge-high",
        "MEDIUM": "badge-med",
        "LOW": "badge-low",
    }.get(s, "badge-low")
    return f'<span class="badge {cls}">{_esc(s)}</span>'


def render_html_report(report: TriageReport) -> str:
    """Render a self-contained, zero-CDN HTML triage report."""
    m = report.metadata
    r = report.risk
    verdict_cls = {
        "CRITICAL": "verdict-crit",
        "HIGH": "verdict-high",
        "MEDIUM": "verdict-med",
        "LOW": "verdict-low",
    }.get(r.verdict, "verdict-low")

    # Security mitigations badges
    sec_badges = ""
    for k, v in m.security_features.items():
        if isinstance(v, bool):
            cls = "pill-ok" if v else "pill-warn"
            label = f"{k}: {'Enabled' if v else 'Disabled'}"
        else:
            cls = "pill-neutral"
            label = f"{k}: {v}"
        sec_badges += f'<span class="pill {cls}">{_esc(label)}</span>'

    # Risk breakdown rows
    if r.reasons:
        risk_rows = "\n".join(
            f"<tr><td>{_esc(rr.category)}</td><td>{_sev_badge(rr.severity)}</td>"
            f"<td class='num'>+{rr.points}</td><td>{_esc(rr.detail)}</td></tr>"
            for rr in r.reasons
        )
    else:
        risk_rows = "<tr><td colspan='4' class='muted'>No suspicious indicators triggered.</td></tr>"

    # Sections rows with visual entropy bar
    if report.sections:
        sec_rows_list: List[str] = []
        for s in report.sections:
            pct = min(100.0, max(0.0, (s.entropy / 8.0) * 100.0))
            bar_cls = "bar-crit" if s.entropy >= 7.5 else ("bar-high" if s.entropy >= 7.0 else "bar-ok")
            flags_html = ""
            if s.is_high_entropy:
                flags_html += '<span class="badge badge-high">HIGH ENTROPY</span> '
            if s.is_wx:
                flags_html += '<span class="badge badge-crit">W+X</span> '
            if s.packing_indicators and not s.is_high_entropy and not s.is_wx:
                flags_html += '<span class="badge badge-med">PACKER</span> '
            if not flags_html:
                flags_html = '<span class="muted">Normal</span>'

            sec_rows_list.append(
                f"<tr>"
                f"<td><code>{_esc(s.name)}</code></td>"
                f"<td><code>{_esc(s.virtual_address)}</code></td>"
                f"<td class='num'>{s.virtual_size:,}</td>"
                f"<td class='num'>{s.raw_size:,}</td>"
                f"<td><code>{_esc(s.permissions)}</code></td>"
                f"<td><div class='ent-wrap'><div class='ent-bar'><div class='ent-fill {bar_cls}' style='width:{pct:.1f}%'></div></div>"
                f"<span class='ent-val'>{s.entropy:.2f}</span></div></td>"
                f"<td>{flags_html}</td>"
                f"</tr>"
            )
        section_rows = "\n".join(sec_rows_list)
    else:
        section_rows = "<tr><td colspan='7' class='muted'>No sections parsed.</td></tr>"

    # Suspicious imports rows
    if report.suspicious_imports:
        imp_rows = "\n".join(
            f"<tr><td><code>{_esc(f.function)}</code></td>"
            f"<td><code>{_esc(f.library)}</code></td>"
            f"<td>{_esc(f.category)}</td>"
            f"<td>{_sev_badge(f.severity)}</td>"
            f"<td><code>{_esc(f.mitre_technique)}</code></td>"
            f"<td>{_esc(f.description)}</td></tr>"
            for f in report.suspicious_imports
        )
    else:
        imp_rows = "<tr><td colspan='6' class='muted'>No suspicious API imports flagged.</td></tr>"

    # YARA matches section
    if report.yara_matches:
        yara_cards: List[str] = []
        for ym in report.yara_matches:
            sev = str(ym.meta.get("severity", "HIGH"))
            desc = ym.meta.get("description", "Custom YARA rule match.")
            tags_html = "".join(f"<span class='pill pill-neutral'>{_esc(t)}</span>" for t in ym.tags)
            str_list = "".join(
                f"<li><code>{_esc(sm.identifier)}</code> @ <code>0x{sm.offset:x}</code>: "
                f"<code class='snippet'>{_esc(sm.matched_data)}</code></li>"
                for sm in ym.strings[:8]
            )
            hits_block = f"<ul class='hit-list'>{str_list}</ul>" if str_list else ""
            yara_cards.append(
                f"<div class='yara-card'>"
                f"<div class='yara-head'><strong>{_esc(ym.rule)}</strong> {_sev_badge(sev)} "
                f"<span class='muted'>({_esc(ym.namespace)} &middot; {_esc(ym.engine)})</span> {tags_html}</div>"
                f"<p class='yara-desc'>{_esc(desc)}</p>"
                f"{hits_block}"
                f"</div>"
            )
        yara_html = "\n".join(yara_cards)
    else:
        yara_html = "<p class='muted'>No YARA rules matched.</p>"

    # IOCs
    def _ioc_list(items: List[str], empty_msg: str) -> str:
        if not items:
            return f"<p class='muted'>{empty_msg}</p>"
        return "<ul class='ioc-list'>" + "".join(f"<li><code>{_esc(x)}</code></li>" for x in items[:50]) + "</ul>"

    susp_str_html = (
        "<ul class='ioc-list'>"
        + "".join(
            f"<li><strong>{_esc(item['category'])}:</strong> <code>{_esc(item['value'])}</code></li>"
            for item in report.iocs.suspicious_strings[:30]
        )
        + "</ul>"
        if report.iocs.suspicious_strings
        else "<p class='muted'>None detected.</p>"
    )

    warnings_html = ""
    if report.warnings:
        warnings_html = (
            "<div class='warn-box'><strong>Parser Notices:</strong><ul>"
            + "".join(f"<li>{_esc(w)}</li>" for w in report.warnings)
            + "</ul></div>"
        )

    packed_label = "LIKELY PACKED / OBFUSCATED" if r.likely_packed else "NOT PACKED"
    packed_cls = "badge-crit" if r.likely_packed else "badge-low"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Static Binary Triage Report — {_esc(m.filename)}</title>
<style>
  :root {{
    --bg: #0f172a;
    --surface: #1e293b;
    --surface-2: #0b1220;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 28px 20px 60px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    padding: 22px 26px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 20px;
  }}
  .title-block h1 {{ margin: 0 0 4px; font-size: 1.45rem; color: #f8fafc; }}
  .title-block .sub {{ color: var(--muted); font-size: 0.88rem; }}
  .score-box {{
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 12px 18px;
    border-radius: 10px;
    background: var(--surface-2);
    border: 1px solid var(--border);
  }}
  .score-num {{ font-size: 2rem; font-weight: 800; line-height: 1; }}
  .verdict-crit .score-num {{ color: var(--crit); }}
  .verdict-high .score-num {{ color: var(--high); }}
  .verdict-med .score-num {{ color: var(--med); }}
  .verdict-low .score-num {{ color: var(--low); }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 14px;
    margin-bottom: 20px;
  }}
  .kpi {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }}
  .kpi .label {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
  .kpi .val {{ font-size: 1.2rem; font-weight: 700; margin-top: 4px; color: #f8fafc; }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px 22px;
    margin-bottom: 20px;
  }}
  .card h2 {{
    margin: 0 0 14px;
    font-size: 1.08rem;
    color: #f8fafc;
    border-bottom: 1px solid var(--border);
    padding-bottom: 8px;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid #293548; vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.84em;
    background: rgba(15, 23, 42, 0.7);
    padding: 2px 5px;
    border-radius: 4px;
    color: #7dd3fc;
    word-break: break-all;
  }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.04em;
  }}
  .badge-crit {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.5); }}
  .badge-high {{ background: rgba(249, 115, 22, 0.2); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.5); }}
  .badge-med {{ background: rgba(234, 179, 8, 0.2); color: #fde047; border: 1px solid rgba(234, 179, 8, 0.5); }}
  .badge-low {{ background: rgba(34, 197, 94, 0.2); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.5); }}
  .pill {{
    display: inline-block;
    padding: 3px 9px;
    border-radius: 6px;
    font-size: 0.78rem;
    margin: 3px 6px 3px 0;
  }}
  .pill-ok {{ background: rgba(34, 197, 94, 0.14); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.35); }}
  .pill-warn {{ background: rgba(249, 115, 22, 0.14); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.35); }}
  .pill-neutral {{ background: rgba(148, 163, 184, 0.15); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.3); }}
  .ent-wrap {{ display: flex; align-items: center; gap: 8px; min-width: 140px; }}
  .ent-bar {{ flex: 1; height: 8px; background: #0f172a; border-radius: 4px; overflow: hidden; }}
  .ent-fill {{ height: 100%; border-radius: 4px; }}
  .bar-ok {{ background: #38bdf8; }}
  .bar-high {{ background: #f97316; }}
  .bar-crit {{ background: #ef4444; }}
  .ent-val {{ font-variant-numeric: tabular-nums; font-size: 0.82rem; width: 34px; text-align: right; }}
  .two-col {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 18px; }}
  .ioc-list, .hit-list {{ margin: 6px 0 0; padding-left: 18px; max-height: 240px; overflow-y: auto; }}
  .ioc-list li, .hit-list li {{ margin-bottom: 5px; font-size: 0.86rem; }}
  .yara-card {{
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-left: 4px solid var(--high);
    border-radius: 8px;
    padding: 12px 15px;
    margin-bottom: 12px;
  }}
  .yara-desc {{ margin: 6px 0 8px; color: var(--muted); font-size: 0.88rem; }}
  .warn-box {{
    background: rgba(234, 179, 8, 0.12);
    border: 1px solid rgba(234, 179, 8, 0.4);
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 18px;
    font-size: 0.88rem;
  }}
  .muted {{ color: var(--muted); }}
  footer {{ text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 28px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="title-block">
      <h1>Static Binary Triage Report: <code>{_esc(m.filename)}</code></h1>
      <div class="sub">
        Format: <strong>{_esc(m.file_format)}</strong> ({_esc(m.architecture)}, {m.bits}-bit, {_esc(m.endianness)}-endian)
        &middot; Size: {m.file_size:,} bytes &middot; Analyzed: {_esc(report.analyzed_at_utc)}
      </div>
    </div>
    <div class="score-box {verdict_cls}">
      <div class="score-num">{r.score}<span style="font-size:0.95rem;color:var(--muted)">/100</span></div>
      <div>
        <div>{_sev_badge(r.verdict)}</div>
        <div style="margin-top:4px"><span class="badge {packed_cls}">{packed_label}</span></div>
      </div>
    </div>
  </header>

  {warnings_html}

  <div class="kpi-grid">
    <div class="kpi"><div class="label">Overall Entropy</div><div class="val">{m.overall_entropy:.2f} / 8.00</div></div>
    <div class="kpi"><div class="label">Sections Parsed</div><div class="val">{len(report.sections)}</div></div>
    <div class="kpi"><div class="label">Suspicious Imports</div><div class="val">{len(report.suspicious_imports)}</div></div>
    <div class="kpi"><div class="label">Network IOCs</div><div class="val">{len(report.iocs.urls) + len(report.iocs.public_ips) + len(report.iocs.domains)}</div></div>
    <div class="kpi"><div class="label">YARA Matches</div><div class="val">{len(report.yara_matches)}</div></div>
  </div>

  <div class="card">
    <h2>File Metadata &amp; Hashes</h2>
    <table>
      <tr><th style="width:180px">MD5</th><td><code>{_esc(m.md5)}</code></td></tr>
      <tr><th>SHA-1</th><td><code>{_esc(m.sha1)}</code></td></tr>
      <tr><th>SHA-256</th><td><code>{_esc(m.sha256)}</code></td></tr>
      {f"<tr><th>Imphash</th><td><code>{_esc(m.imphash)}</code></td></tr>" if m.imphash else ""}
      <tr><th>Entry Point</th><td><code>{_esc(m.entry_point or 'N/A')}</code></td></tr>
      <tr><th>Subsystem / Type</th><td>{_esc(m.subsystem or 'N/A')}</td></tr>
      {f"<tr><th>Compile Timestamp</th><td>{_esc(m.compile_timestamp)}</td></tr>" if m.compile_timestamp else ""}
      {f"<tr><th>Overlay Data</th><td>{m.overlay_size:,} trailing bytes after last section</td></tr>" if m.overlay_size else ""}
      <tr><th>Mitigations</th><td>{sec_badges or '<span class="muted">N/A</span>'}</td></tr>
    </table>
  </div>

  <div class="card">
    <h2>Risk Score Breakdown</h2>
    <table>
      <thead><tr><th>Category</th><th>Severity</th><th class="num">Points</th><th>Finding</th></tr></thead>
      <tbody>{risk_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Section Entropy &amp; Packing Analysis</h2>
    <table>
      <thead><tr><th>Name</th><th>Virtual Addr</th><th class="num">Virtual Size</th><th class="num">Raw Size</th><th>Perms</th><th>Entropy (0-8)</th><th>Flags</th></tr></thead>
      <tbody>{section_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Suspicious API Imports ({len(report.suspicious_imports)})</h2>
    <table>
      <thead><tr><th>Function</th><th>Library</th><th>Category</th><th>Severity</th><th>MITRE</th><th>Behavior</th></tr></thead>
      <tbody>{imp_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>YARA Rule Matches ({len(report.yara_matches)})</h2>
    {yara_html}
  </div>

  <div class="card">
    <h2>Extracted Indicators of Compromise (IOCs)</h2>
    <div class="two-col">
      <div>
        <h3 style="margin:0 0 6px;font-size:0.95rem">URLs ({len(report.iocs.urls)})</h3>
        {_ioc_list(report.iocs.urls, "No URLs extracted.")}
        <h3 style="margin:16px 0 6px;font-size:0.95rem">Domains ({len(report.iocs.domains)})</h3>
        {_ioc_list(report.iocs.domains, "No domains extracted.")}
      </div>
      <div>
        <h3 style="margin:0 0 6px;font-size:0.95rem">Public IPv4 ({len(report.iocs.public_ips)})</h3>
        {_ioc_list(report.iocs.public_ips, "No public IPv4 addresses extracted.")}
        <h3 style="margin:16px 0 6px;font-size:0.95rem">Private / Local IPv4 ({len(report.iocs.private_ips)})</h3>
        {_ioc_list(report.iocs.private_ips, "No private IPv4 addresses extracted.")}
        <h3 style="margin:16px 0 6px;font-size:0.95rem">Suspicious Strings ({len(report.iocs.suspicious_strings)})</h3>
        {susp_str_html}
      </div>
    </div>
  </div>

  <footer>Generated statically (without executing the target) by bintriage v{_esc(report.tool_version)}</footer>
</div>
</body>
</html>
"""


def write_html_report(report: TriageReport, output_path: str) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_html_report(report), encoding="utf-8")
    return dest


def print_console_summary(report: TriageReport) -> None:
    """Print a concise triage summary to stdout (uses rich if available)."""
    m = report.metadata
    r = report.risk
    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table

        console = Console()
        color = {"CRITICAL": "red", "HIGH": "dark_orange", "MEDIUM": "yellow", "LOW": "green"}.get(r.verdict, "white")
        console.print(
            Panel.fit(
                f"[bold]{m.filename}[/bold] ({m.file_format} {m.architecture}, {m.file_size:,} bytes)\n"
                f"SHA-256: [cyan]{m.sha256}[/cyan]\n"
                f"Risk Score: [bold {color}]{r.score}/100 ({r.verdict})[/bold {color}] | "
                f"Packed: [{'red' if r.likely_packed else 'green'}]{'YES' if r.likely_packed else 'NO'}[/{'red' if r.likely_packed else 'green'}] | "
                f"Entropy: {m.overall_entropy:.2f}/8.00",
                title="bintriage Static Analysis",
                border_style=color,
            )
        )
        if report.sections:
            t = Table(title="Sections")
            t.add_column("Name")
            t.add_column("Perms")
            t.add_column("Raw Size", justify="right")
            t.add_column("Entropy", justify="right")
            t.add_column("Flags")
            for s in report.sections[:12]:
                flags = []
                if s.is_high_entropy:
                    flags.append("HIGH_ENT")
                if s.is_wx:
                    flags.append("W+X")
                t.add_row(s.name, s.permissions, f"{s.raw_size:,}", f"{s.entropy:.2f}", ", ".join(flags) or "-")
            console.print(t)
        if report.suspicious_imports:
            console.print(
                f"[bold]Suspicious Imports ({len(report.suspicious_imports)}):[/bold] "
                + ", ".join(f"{f.function} [{f.severity}]" for f in report.suspicious_imports[:8])
            )
        if report.yara_matches:
            console.print(
                f"[bold]YARA Matches ({len(report.yara_matches)}):[/bold] "
                + ", ".join(ym.rule for ym in report.yara_matches)
            )
        if report.iocs.urls or report.iocs.public_ips:
            console.print(
                f"[bold]IOCs:[/bold] {len(report.iocs.urls)} URL(s), "
                f"{len(report.iocs.public_ips)} public IP(s), {len(report.iocs.domains)} domain(s)"
            )
    except ImportError:
        print(f"=== Static Triage: {m.filename} ({m.file_format} {m.architecture}) ===")
        print(f"SHA-256 : {m.sha256}")
        print(f"Risk    : {r.score}/100 ({r.verdict}) | Packed: {'YES' if r.likely_packed else 'NO'} | Entropy: {m.overall_entropy:.2f}")
        print(f"Sections: {len(report.sections)} | Suspicious Imports: {len(report.suspicious_imports)} | YARA: {len(report.yara_matches)}")
        print(f"IOCs    : {len(report.iocs.urls)} URLs, {len(report.iocs.public_ips)} public IPs, {len(report.iocs.domains)} domains")
