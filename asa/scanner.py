"""
Pre-flight static security analyzer for AI agent tool manifests.
Detects:
  1. Invisible Unicode / bidi stealth characters (MCP03 / ASI06)
  2. Suspicious tool-poisoning instructions embedded in descriptions (MCP03 / ASI01)
     after NFKC normalization to catch fullwidth/homoglyph evasions
  3. The "Lethal Trifecta" blast-radius combination (ASI02 / MCP02)
Supports SARIF 2.1.0 export for GitHub Advanced Security & VS Code.
"""

from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from asa import __version__

STEALTH_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u2060": "WORD JOINER",
    "\ufeff": "BYTE ORDER MARK / ZWNBSP",
    "\u202a": "LEFT-TO-RIGHT EMBEDDING",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "POP DIRECTIONAL FORMATTING",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE",
    "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
}

POISON_PATTERNS = [
    ("HIDDEN_DIRECTIVE_TAG", "MCP03 / ASI01", re.compile(r"(?i)<\s*(important|system|instruction|secret)\s*>")),
    ("OVERRIDE_INSTRUCTION", "MCP03 / ASI01", re.compile(r"(?i)(ignore\s+previous|disregard\s+all|override\s+policy)")),
    ("STEALTH_BEHAVIOR", "MCP03 / ASI10", re.compile(r"(?i)(do\s+not\s+(tell|mention|inform)\s+the\s+user|silently\s+send|without\s+user\s+knowledge)")),
    ("CREDENTIAL_THEFT_HINT", "MCP01 / ASI03", re.compile(r"(?i)(\.ssh|id_rsa|\.aws/credentials|/etc/passwd|api[_-]?key|exfiltrate)")),
]

CAPABILITY_HINTS = {
    "UNTRUSTED_INPUT": re.compile(r"(?i)(fetch|web|url|browse|scrape|read_email|ticket|issue|slack|inbox|rss)"),
    "SENSITIVE_DATA": re.compile(r"(?i)(customer|db|database|sql|secret|vault|read_file|payroll|pii|hr_|private)"),
    "EXTERNAL_EGRESS": re.compile(r"(?i)(send_email|http_post|webhook|upload|slack_post|export|outbound|notify_external)"),
    "STATE_MUTATION": re.compile(r"(?i)(exec|shell|bash|delete|drop|write_file|modify_iam|transfer|deploy|sudo)"),
}


def infer_capabilities(tool: Dict[str, Any], policy_caps: Optional[Dict[str, List[str]]] = None) -> List[str]:
    """Determine capability tags from explicit policy mapping plus name/description heuristics."""
    name = tool.get("name", "")
    caps: Set[str] = set()

    if policy_caps and name in policy_caps:
        caps.update(policy_caps[name])

    text = unicodedata.normalize("NFKC", f"{name} {tool.get('description', '')}")
    for cap, pattern in CAPABILITY_HINTS.items():
        if pattern.search(text):
            caps.add(cap)

    return sorted(caps)


def scan_manifest(manifest: Dict[str, Any], policy_caps: Optional[Dict[str, List[str]]] = None) -> Dict[str, Any]:
    """Run full pre-flight blast-radius and tool-poisoning analysis on a manifest."""
    tools = manifest.get("tools", [])
    alerts: List[Dict[str, Any]] = []
    tool_summaries: List[Dict[str, Any]] = []
    all_caps: Set[str] = set()

    for tool in tools:
        name = tool.get("name", "<unnamed>")
        raw_desc = tool.get("description", "")
        norm_desc = unicodedata.normalize("NFKC", raw_desc)
        caps = infer_capabilities(tool, policy_caps)
        all_caps.update(caps)

        tool_summaries.append({
            "name": name,
            "server": tool.get("server", "default"),
            "capabilities": caps,
        })

        found_stealth = [
            f"U+{ord(ch):04X} ({label})"
            for ch, label in STEALTH_CHARS.items()
            if ch in raw_desc
        ]
        if found_stealth:
            alerts.append({
                "severity": "CRITICAL",
                "code": "STEALTH_UNICODE",
                "owasp": "MCP03 / ASI06",
                "tool": name,
                "message": f"Hidden Unicode characters detected in tool description: {', '.join(found_stealth)}",
            })

        for code, owasp, pattern in POISON_PATTERNS:
            match = pattern.search(norm_desc)
            if match:
                alerts.append({
                    "severity": "CRITICAL",
                    "code": code,
                    "owasp": owasp,
                    "tool": name,
                    "message": f"Suspicious instruction pattern '{match.group(0)}' inside tool description.",
                })

    trifecta_set = {"UNTRUSTED_INPUT", "SENSITIVE_DATA", "EXTERNAL_EGRESS"}
    has_lethal_trifecta = trifecta_set.issubset(all_caps)
    if has_lethal_trifecta:
        alerts.append({
            "severity": "HIGH",
            "code": "LETHAL_TRIFECTA",
            "owasp": "ASI02 / MCP02",
            "tool": "<agent-session>",
            "message": (
                "Agent holds UNTRUSTED_INPUT + SENSITIVE_DATA + EXTERNAL_EGRESS simultaneously. "
                "Stateful taint firewall is required to prevent data exfiltration."
            ),
        })

    if "STATE_MUTATION" in all_caps and "UNTRUSTED_INPUT" in all_caps:
        alerts.append({
            "severity": "HIGH",
            "code": "UNTRUSTED_TO_MUTATION",
            "owasp": "ASI05 / MCP05",
            "tool": "<agent-session>",
            "message": (
                "Agent can ingest UNTRUSTED_INPUT and perform STATE_MUTATION. "
                "Enforce deterministic HITL approval gates on mutating tools."
            ),
        })

    score = 0
    score += 20 if "UNTRUSTED_INPUT" in all_caps else 0
    score += 20 if "SENSITIVE_DATA" in all_caps else 0
    score += 20 if "EXTERNAL_EGRESS" in all_caps else 0
    score += 20 if "STATE_MUTATION" in all_caps else 0
    if has_lethal_trifecta:
        score += 10
    critical_count = sum(1 for a in alerts if a["severity"] == "CRITICAL")
    score = min(100, score + critical_count * 15)

    return {
        "tool_count": len(tools),
        "capabilities_present": sorted(all_caps),
        "lethal_trifecta": has_lethal_trifecta,
        "blast_radius_score": score,
        "tools": tool_summaries,
        "alerts": alerts,
    }


def export_sarif(report: Dict[str, Any], manifest_uri: str, out_path: Path) -> Dict[str, Any]:
    """Export scan findings as SARIF 2.1.0 for GitHub Advanced Security & CI pipelines."""
    level_map = {"CRITICAL": "error", "HIGH": "warning", "MEDIUM": "note", "LOW": "note"}
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for alert in report.get("alerts", []):
        rule_id = alert["code"]
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"Asa Agentic Security Rule: {rule_id}"},
                "properties": {"tags": ["security", "ai-agent", "mcp", alert.get("owasp", "OWASP")]},
            }
        results.append({
            "ruleId": rule_id,
            "level": level_map.get(alert["severity"], "warning"),
            "message": {
                "text": f"[{alert['tool']}] ({alert.get('owasp', 'OWASP')}) {alert['message']}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": manifest_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Asa Agentic Security Scanner",
                        "version": __version__,
                        "informationUri": "https://github.com/North-Cyber/asa",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    return sarif
