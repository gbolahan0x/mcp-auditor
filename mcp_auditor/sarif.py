"""SARIF 2.1.0 rendering, so findings can gate GitHub code scanning.

Deterministic like the rest of the tool: same reports in, same SARIF out.
No network, no model calls, stdlib only.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from . import __version__
from .checks import Report

# SARIF result levels: error / warning / note / none.
_LEVELS = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
# GitHub code scanning sorts by security-severity (0.0-10.0) when present.
_SECURITY_SEVERITY = {"Critical": "9.0", "High": "7.0", "Medium": "4.0", "Low": "1.0"}


def _rule_name(title: str) -> str:
    """Stable rule label: drop per-finding detail in parentheses/quotes."""
    name = re.sub(r"\s*\([^)]*\)", "", title)
    name = re.sub(r"'[^']*'", "", name)
    return re.sub(r"\s+", " ", name).strip()


def _fingerprint(source: str, check_id: str, location: str, detail: str) -> str:
    raw = "\x00".join([source, check_id, location, detail])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def render_sarif(reports: list[Report]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for report in reports:
        uri = report.source if report.source not in ("-", "<input>") else "stdin"
        for finding in report.findings:
            if finding.check_id not in rules:
                rules[finding.check_id] = {
                    "id": finding.check_id,
                    "name": _rule_name(finding.title),
                    "shortDescription": {"text": _rule_name(finding.title)},
                    "fullDescription": {"text": finding.detail},
                    "help": {"text": finding.recommendation},
                    "defaultConfiguration": {"level": _LEVELS[finding.severity]},
                    "properties": {
                        "tags": ["security"],
                        "security-severity": _SECURITY_SEVERITY[finding.severity],
                    },
                }
            results.append({
                "ruleId": finding.check_id,
                "level": _LEVELS[finding.severity],
                "kind": "fail",
                "message": {
                    "text": f"{finding.title} at {finding.location}: "
                            f"{finding.detail} Fix: {finding.recommendation}"
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [{
                        "name": finding.location,
                        "kind": "member",
                    }],
                }],
                "partialFingerprints": {
                    "mcpAuditor/v1": _fingerprint(
                        report.source, finding.check_id,
                        finding.location, finding.detail),
                },
                "properties": {"severity": finding.severity},
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "mcp-auditor",
                    "version": __version__,
                    "informationUri": "https://github.com/Gbolahan0x/mcp-auditor",
                    "rules": [rules[k] for k in sorted(rules)],
                },
            },
            "results": results,
        }],
    }
