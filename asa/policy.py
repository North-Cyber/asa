"""
Declarative policy loader and schema validator for Asa (asa-policy/v1).
Supports both 'enforce' (blocking) and 'shadow' (audit-only rollout) modes.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List


class PolicyError(ValueError):
    """Raised when an Asa policy file is malformed."""


class AsaPolicy:
    def __init__(self, raw: Dict[str, Any]) -> None:
        if raw.get("schema") != "asa-policy/v1":
            raise PolicyError("Unsupported or missing schema (expected 'asa-policy/v1').")

        mode = str(raw.get("enforcement_mode", "enforce")).lower()
        if mode not in {"enforce", "shadow"}:
            raise PolicyError(f"Invalid enforcement_mode '{mode}' (expected 'enforce' or 'shadow').")

        self.raw = raw
        self.policy_id: str = raw.get("policy_id", "unnamed-policy")
        self.enforcement_mode: str = mode
        self.require_lockfile: bool = bool(raw.get("require_lockfile_verification", True))
        self.allowed_origins: List[str] = list(
            raw.get("allowed_origins", ["http://localhost", "http://127.0.0.1"])
        )
        self.tool_capabilities: Dict[str, List[str]] = raw.get("tool_capabilities", {})
        self.taint_rules: List[Dict[str, Any]] = raw.get("taint_rules", [])
        self.hitl_capabilities: List[str] = raw.get("hitl_required_capabilities", [])
        self.blocked_arg_patterns: List[Dict[str, Any]] = []

        for entry in raw.get("blocked_argument_patterns", []):
            self.blocked_arg_patterns.append({
                "id": entry["id"],
                "owasp": entry.get("owasp", "ASI02 / MCP05"),
                "reason": entry["reason"],
                "regex": re.compile(entry["pattern"]),
            })

    @classmethod
    def from_file(cls, path: Path) -> "AsaPolicy":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(data)

    def capabilities_for(self, tool_name: str) -> List[str]:
        return list(self.tool_capabilities.get(tool_name, []))
