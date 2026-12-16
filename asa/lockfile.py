"""
Cryptographic tool pinning and rug-pull detection for MCP / agent tool manifests.
Mitigates OWASP ASI04 (Agentic Supply Chain), MCP03 (Tool Poisoning),
MCP04 (Dependency Tampering), and MCP09 (Shadow MCP Servers).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible object deterministically."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def hash_tool(tool: Dict[str, Any]) -> str:
    """Compute SHA-256 fingerprint of a tool's security-relevant definition."""
    pinned_fields = {
        "name": tool.get("name", ""),
        "server": tool.get("server", "default"),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    digest = hashlib.sha256(canonical_json(pinned_fields).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def build_lockfile(manifest: Dict[str, Any], source_name: str = "manifest.json") -> Dict[str, Any]:
    """Generate an asa.lock.json dictionary from an approved tool manifest."""
    tools_map: Dict[str, Dict[str, Any]] = {}
    for tool in manifest.get("tools", []):
        name = tool["name"]
        tools_map[name] = {
            "server": tool.get("server", "default"),
            "sha256": hash_tool(tool),
        }

    return {
        "schema": "asa-lock/v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_manifest": source_name,
        "tool_count": len(tools_map),
        "tools": tools_map,
    }


def save_lockfile(lockfile: Dict[str, Any], path: Path) -> None:
    path.write_text(json.dumps(lockfile, indent=2) + "\n", encoding="utf-8")


def load_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_manifest(manifest: Dict[str, Any], lockfile: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compare a live tool manifest against a pinned lockfile.
    Detects MODIFIED (rug-pull), UNPINNED (shadow tool), and REMOVED tools.
    """
    pinned = lockfile.get("tools", {})
    live_tools = {t["name"]: t for t in manifest.get("tools", [])}

    findings: List[Dict[str, str]] = []

    for name, tool in live_tools.items():
        live_hash = hash_tool(tool)
        if name not in pinned:
            findings.append({
                "status": "UNPINNED",
                "tool": name,
                "owasp": "MCP09 / ASI04",
                "detail": "Tool is not present in asa.lock.json (unapproved shadow tool).",
                "live_hash": live_hash,
            })
        elif pinned[name]["sha256"] != live_hash:
            findings.append({
                "status": "MODIFIED",
                "tool": name,
                "owasp": "MCP03 / ASI04",
                "detail": "Tool definition or schema changed since lock (possible rug-pull attack).",
                "expected_hash": pinned[name]["sha256"],
                "live_hash": live_hash,
            })

    for name in pinned:
        if name not in live_tools:
            findings.append({
                "status": "REMOVED",
                "tool": name,
                "owasp": "ASI04",
                "detail": "Pinned tool is missing from live manifest.",
            })

    return {
        "verified": len(findings) == 0,
        "checked_tools": len(live_tools),
        "finding_count": len(findings),
        "findings": findings,
    }
