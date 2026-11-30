"""Dual-backend YARA rule engine (native yara-python with pure-Python fallback)."""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import YaraMatch, YaraStringMatch

try:
    import yara as _native_yara  # type: ignore
except ImportError:
    _native_yara = None


def _strip_comments(source: str) -> str:
    """Remove C-style /* ... */ and // ... comments while preserving quoted strings."""
    out: List[str] = []
    i = 0
    n = len(source)
    in_str = False
    in_regex = False
    while i < n:
        ch = source[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                out.append(source[i])
            elif ch == '"':
                in_str = False
            i += 1
        elif in_regex:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                out.append(source[i])
            elif ch == "/":
                in_regex = False
            i += 1
        else:
            if ch == '"':
                in_str = True
                out.append(ch)
                i += 1
            elif ch == "/" and i + 1 < n and source[i + 1] == "/":
                while i < n and source[i] != "\n":
                    i += 1
            elif ch == "/" and i + 1 < n and source[i + 1] == "*":
                i += 2
                while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                    i += 1
                i += 2
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def _hex_pattern_to_regex(hex_body: str) -> bytes:
    """Convert YARA hex string body like '4D 5A ?? [2-4] 50 45' to bytes regex."""
    tokens = hex_body.strip().split()
    parts: List[bytes] = []
    for tok in tokens:
        if tok == "??":
            parts.append(b".")
        elif tok.startswith("[") and tok.endswith("]"):
            inner = tok[1:-1].strip()
            if "-" in inner:
                lo, hi = inner.split("-", 1)
                lo_s = lo.strip() or "0"
                hi_s = hi.strip() or ""
                parts.append(f".{{{lo_s},{hi_s}}}".encode("ascii"))
            else:
                parts.append(f".{{{inner}}}".encode("ascii"))
        elif len(tok) == 2 and all(c in "0123456789abcdefABCDEF?" for c in tok):
            if "?" in tok:
                parts.append(b".")
            else:
                byte_val = bytes([int(tok, 16)])
                parts.append(re.escape(byte_val))
        else:
            # Handle contiguous hex without spaces
            cleaned = re.sub(r"\s+", "", tok)
            for j in range(0, len(cleaned), 2):
                pair = cleaned[j : j + 2]
                if len(pair) == 2:
                    if "?" in pair:
                        parts.append(b".")
                    else:
                        parts.append(re.escape(bytes([int(pair, 16)])))
    return b"".join(parts)


def _compile_yara_string_def(line: str) -> Optional[Tuple[str, List[re.Pattern[bytes]]]]:
    """Parse a single YARA string definition line into (identifier, [compiled byte regexes])."""
    m = re.match(r"^\s*(\$[A-Za-z0-9_]+)\s*=\s*(.+)$", line.strip())
    if not m:
        return None
    ident, rhs = m.group(1), m.group(2).strip()
    patterns: List[re.Pattern[bytes]] = []

    if rhs.startswith('"'):
        # Extract quoted string handling escapes
        i = 1
        chars: List[str] = []
        while i < len(rhs):
            if rhs[i] == "\\" and i + 1 < len(rhs):
                nxt = rhs[i + 1]
                esc_map = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"'}
                if nxt == "x" and i + 3 < len(rhs):
                    chars.append(chr(int(rhs[i + 2 : i + 4], 16)))
                    i += 4
                    continue
                chars.append(esc_map.get(nxt, nxt))
                i += 2
            elif rhs[i] == '"':
                break
            else:
                chars.append(rhs[i])
                i += 1
        literal = "".join(chars)
        mods = set(rhs[i + 1 :].lower().split())
        flags = re.IGNORECASE if "nocase" in mods else 0

        use_wide = "wide" in mods
        use_ascii = "ascii" in mods or not use_wide

        if use_ascii:
            raw = re.escape(literal.encode("latin-1", errors="ignore"))
            if "fullword" in mods:
                raw = rb"(?<![A-Za-z0-9_])" + raw + rb"(?![A-Za-z0-9_])"
            patterns.append(re.compile(raw, flags))
        if use_wide:
            raw_w = re.escape(literal.encode("utf-16le", errors="ignore"))
            patterns.append(re.compile(raw_w, flags))

    elif rhs.startswith("{"):
        end_idx = rhs.rfind("}")
        if end_idx != -1:
            hex_re = _hex_pattern_to_regex(rhs[1:end_idx])
            patterns.append(re.compile(hex_re, re.DOTALL))

    elif rhs.startswith("/"):
        # Regex /pattern/modifiers
        end_idx = rhs.rfind("/")
        if end_idx > 0:
            body = rhs[1:end_idx]
            mod_str = rhs[end_idx + 1 :].lower()
            flags = 0
            if "i" in mod_str or "nocase" in mod_str:
                flags |= re.IGNORECASE
            if "s" in mod_str:
                flags |= re.DOTALL
            try:
                patterns.append(re.compile(body.encode("latin-1"), flags))
            except re.error:
                return None

    return (ident, patterns) if patterns else None


def _parse_rules_text(source: str, namespace: str) -> List[Dict[str, Any]]:
    """Parse YARA rule definitions from text into structured rule dicts."""
    cleaned = _strip_comments(source)
    rules: List[Dict[str, Any]] = []

    rule_hdr_re = re.compile(
        r"\b(?:private\s+|global\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([^{]+))?\{"
    )

    pos = 0
    while True:
        m = rule_hdr_re.search(cleaned, pos)
        if not m:
            break
        rule_name = m.group(1)
        tags_raw = (m.group(2) or "").strip()
        tags = [t.strip() for t in tags_raw.split() if t.strip()]

        # Match balanced braces for rule body
        depth = 1
        i = m.end()
        in_str = False
        while i < len(cleaned) and depth > 0:
            c = cleaned[i]
            if in_str:
                if c == "\\" and i + 1 < len(cleaned):
                    i += 2
                    continue
                if c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
            i += 1
        body = cleaned[m.end() : i - 1]
        pos = i

        # Split sections: meta:, strings:, condition:
        sec_re = re.compile(r"\b(meta|strings|condition)\s*:")
        sec_matches = list(sec_re.finditer(body))
        sections: Dict[str, str] = {}
        for idx, sm in enumerate(sec_matches):
            start = sm.end()
            end = sec_matches[idx + 1].start() if idx + 1 < len(sec_matches) else len(body)
            sections[sm.group(1)] = body[start:end].strip()

        meta: Dict[str, Any] = {}
        if "meta" in sections:
            for line in sections["meta"].splitlines():
                mm = re.match(r"^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$", line)
                if mm:
                    k, v = mm.group(1), mm.group(2).strip()
                    if v.startswith('"') and v.endswith('"'):
                        meta[k] = v[1:-1]
                    elif v.lower() in ("true", "false"):
                        meta[k] = v.lower() == "true"
                    else:
                        try:
                            meta[k] = int(v, 0)
                        except ValueError:
                            meta[k] = v

        string_defs: Dict[str, List[re.Pattern[bytes]]] = {}
        if "strings" in sections:
            for line in sections["strings"].splitlines():
                parsed = _compile_yara_string_def(line)
                if parsed:
                    string_defs[parsed[0]] = parsed[1]

        condition = sections.get("condition", "false").strip()
        rules.append(
            {
                "name": rule_name,
                "namespace": namespace,
                "tags": tags,
                "meta": meta,
                "strings": string_defs,
                "condition": condition,
            }
        )
    return rules


def _eval_condition(
    condition: str,
    hits: Dict[str, List[Tuple[int, bytes]]],
    all_ids: List[str],
    data: bytes,
) -> bool:
    """Safely evaluate common YARA condition expressions."""
    expr = condition.strip()

    def _uint16(offset: int) -> int:
        if 0 <= offset <= len(data) - 2:
            return struct.unpack_from("<H", data, offset)[0]
        return 0

    def _uint32(offset: int) -> int:
        if 0 <= offset <= len(data) - 4:
            return struct.unpack_from("<I", data, offset)[0]
        return 0

    def _matched_count(ids: List[str]) -> int:
        return sum(1 for sid in ids if hits.get(sid))

    def _resolve_set(set_spec: str) -> List[str]:
        spec = set_spec.strip()
        if spec == "them":
            return all_ids
        if spec.startswith("(") and spec.endswith(")"):
            items = [x.strip() for x in spec[1:-1].split(",")]
            resolved: List[str] = []
            for it in items:
                if it.endswith("*"):
                    pref = it[:-1]
                    resolved.extend([sid for sid in all_ids if sid.startswith(pref)])
                elif it in all_ids:
                    resolved.append(it)
            return list(dict.fromkeys(resolved))
        return []

    # Replace quantifiers like "all of them", "any of ($a*)", "2 of ($s*)"
    quant_re = re.compile(r"\b(all|any|\d+)\s+of\s+(them|\([^)]+\))")

    def _quant_repl(m: re.Match[str]) -> str:
        quant, target = m.group(1), m.group(2)
        ids = _resolve_set(target)
        matched = _matched_count(ids)
        if quant == "all":
            return "True" if (len(ids) > 0 and matched == len(ids)) else "False"
        if quant == "any":
            return "True" if matched >= 1 else "False"
        return "True" if matched >= int(quant) else "False"

    expr = quant_re.sub(_quant_repl, expr)

    # Replace #id (match count)
    expr = re.sub(
        r"#([A-Za-z0-9_]+)",
        lambda m: str(len(hits.get("$" + m.group(1), []))),
        expr,
    )

    # Replace $id (boolean presence)
    expr = re.sub(
        r"\$([A-Za-z0-9_]+)",
        lambda m: "True" if hits.get("$" + m.group(1)) else "False",
        expr,
    )

    # Normalize YARA filesize units (e.g., 500KB, 10MB)
    expr = re.sub(r"\b(\d+)KB\b", lambda m: str(int(m.group(1)) * 1024), expr)
    expr = re.sub(r"\b(\d+)MB\b", lambda m: str(int(m.group(1)) * 1024 * 1024), expr)
    expr = re.sub(r"\btrue\b", "True", expr, flags=re.I)
    expr = re.sub(r"\bfalse\b", "False", expr, flags=re.I)

    safe_globals: Dict[str, Any] = {"__builtins__": {}}
    safe_locals: Dict[str, Any] = {
        "filesize": len(data),
        "uint16": _uint16,
        "uint32": _uint32,
        "True": True,
        "False": False,
    }
    try:
        return bool(eval(expr, safe_globals, safe_locals))  # noqa: S307
    except Exception:
        return False


def _collect_rule_files(rule_paths: List[str]) -> List[Path]:
    files: List[Path] = []
    for raw in rule_paths:
        p = Path(raw)
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in (".yar", ".yara"):
                    files.append(child)
    return files


def run_yara_rules(data: bytes, rule_paths: List[str]) -> Tuple[List[YaraMatch], List[str]]:
    """Run YARA rules against raw binary bytes.

    Uses native yara-python when installed; falls back to built-in Python YARA engine.
    """
    matches: List[YaraMatch] = []
    warnings: List[str] = []
    rule_files = _collect_rule_files(rule_paths)

    if not rule_files:
        return matches, warnings

    if _native_yara is not None:
        filepaths = {f"{rf.stem}_{idx}": str(rf) for idx, rf in enumerate(rule_files)}
        try:
            compiled = _native_yara.compile(filepaths=filepaths)
            for ym in compiled.match(data=data):
                str_matches: List[YaraStringMatch] = []
                for sm in getattr(ym, "strings", []):
                    ident = getattr(sm, "identifier", str(sm))
                    for inst in getattr(sm, "instances", []):
                        preview = inst.matched_data[:64].decode("latin-1", errors="replace")
                        str_matches.append(
                            YaraStringMatch(
                                identifier=ident,
                                offset=int(inst.offset),
                                matched_data=preview,
                            )
                        )
                matches.append(
                    YaraMatch(
                        rule=ym.rule,
                        namespace=ym.namespace,
                        tags=list(ym.tags),
                        meta=dict(ym.meta),
                        strings=str_matches[:25],
                        engine="yara-python",
                    )
                )
            return matches, warnings
        except Exception as exc:
            warnings.append(f"Native yara-python error ({exc}); falling back to built-in engine.")

    # Pure-Python fallback engine
    for rf in rule_files:
        try:
            text = rf.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            warnings.append(f"Could not read YARA rule file {rf}: {exc}")
            continue

        parsed_rules = _parse_rules_text(text, namespace=rf.stem)
        for rule in parsed_rules:
            hits: Dict[str, List[Tuple[int, bytes]]] = {}
            for ident, regex_list in rule["strings"].items():
                ident_hits: List[Tuple[int, bytes]] = []
                for rgx in regex_list:
                    for m in rgx.finditer(data):
                        ident_hits.append((m.start(), m.group(0)))
                        if len(ident_hits) >= 20:
                            break
                if ident_hits:
                    hits[ident] = ident_hits

            all_ids = list(rule["strings"].keys())
            if _eval_condition(rule["condition"], hits, all_ids, data):
                str_matches = []
                for ident, hit_list in hits.items():
                    for offset, raw_bytes in hit_list[:5]:
                        preview = raw_bytes[:64].decode("latin-1", errors="replace")
                        str_matches.append(
                            YaraStringMatch(
                                identifier=ident,
                                offset=offset,
                                matched_data=preview,
                            )
                        )
                matches.append(
                    YaraMatch(
                        rule=rule["name"],
                        namespace=rule["namespace"],
                        tags=rule["tags"],
                        meta=rule["meta"],
                        strings=str_matches[:25],
                        engine="builtin",
                    )
                )

    return matches, warnings


def get_default_ruleset_path() -> Optional[str]:
    """Locate the bundled default_triage.yar file relative to the package."""
    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir.parent / "rules" / "default_triage.yar",
        pkg_dir / "rules" / "default_triage.yar",
    ]
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None
