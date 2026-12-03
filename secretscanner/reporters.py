from __future__ import annotations

import json
import os
import sys
from collections import Counter
from typing import TextIO

from . import __version__
from .rules import RULES, SEVERITIES
from .scanner import Finding

COLORS = {
    "critical": "\033[1;37;41m",
    "high": "\033[1;31m",
    "medium": "\033[1;33m",
    "low": "\033[1;36m",
    "dim": "\033[2m",
    "bold": "\033[1m",
    "green": "\033[1;32m",
    "reset": "\033[0m",
}

SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def use_color(stream: TextIO, force_off: bool = False) -> bool:
    if force_off or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def _c(text: str, color: str, enabled: bool) -> str:
    return f"{COLORS[color]}{text}{COLORS['reset']}" if enabled else text


def render_text(findings: list[Finding], color: bool, show_secrets: bool = False, scanned: str = "") -> str:
    out: list[str] = []
    if not findings:
        out.append(_c("✔ No secrets found.", "green", color) + (f" {scanned}" if scanned else ""))
        return "\n".join(out) + "\n"

    for f in findings:
        secret = f.secret if show_secrets else f.masked_secret
        sev = _c(f" {f.severity.upper()} ", f.severity, color)
        out.append(f"{sev} {_c(f.rule_name, 'bold', color)}  [{f.rule_id}]")
        out.append(f"  File:    {f.file}:{f.line}:{f.column}")
        if f.commit:
            out.append(f"  Commit:  {f.commit}  ({f.author}, {f.date})")
        out.append(f"  Secret:  {secret}   {_c(f'entropy={f.entropy}', 'dim', color)}")
        line = f.line_content if show_secrets else f.line_content.replace(f.secret, f.masked_secret)
        out.append(_c(f"  > {line}", "dim", color))
        out.append("")

    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts[s])
    out.append(_c(f"✖ Found {len(findings)} potential secret(s): {summary}", "high", color))
    return "\n".join(out) + "\n"


def render_json(findings: list[Finding], show_secrets: bool = False) -> str:
    payload = {
        "tool": "secret-scanner",
        "version": __version__,
        "total": len(findings),
        "findings": [f.to_dict(show_secret=show_secrets) for f in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_sarif(findings: list[Finding]) -> str:
    used = {f.rule_id for f in findings}
    rule_meta = {r.id: r for r in RULES}
    rules = []
    for rule_id in sorted(used):
        rule = rule_meta.get(rule_id)
        name = rule.name if rule else "High Entropy String"
        severity = rule.severity if rule else "low"
        rules.append({
            "id": rule_id,
            "name": name.replace(" ", ""),
            "shortDescription": {"text": f"Possible {name} committed to the repository"},
            "defaultConfiguration": {"level": SARIF_LEVELS[severity]},
            "properties": {"tags": ["security", "secrets"], "severity": severity},
        })

    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVELS[f.severity],
            "message": {"text": f"{f.rule_name} detected ({f.masked_secret})"},
            "partialFingerprints": {"secretFingerprint/v1": f.fingerprint},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line, "startColumn": f.column},
                }
            }],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "secret-scanner",
                "version": __version__,
                "informationUri": "https://github.com/",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2) + "\n"


def write_report(findings: list[Finding], fmt: str, output: str | None,
                 show_secrets: bool = False, no_color: bool = False, scanned: str = "") -> None:
    stream = sys.stdout
    if fmt == "json":
        text = render_json(findings, show_secrets)
    elif fmt == "sarif":
        text = render_sarif(findings)
    else:
        text = render_text(findings, color=output is None and use_color(stream, no_color),
                           show_secrets=show_secrets, scanned=scanned)
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        stream.write(text)
