"""
Tamper-evident, hash-chained compliance audit ledger (JSON Lines) + SIEM CEF exporter.
Mitigates OWASP MCP08 (Lack of Audit and Telemetry) and supports EU AI Act / NIST AI RMF evidence.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from asa import __version__
from asa.lockfile import canonical_json

GENESIS_HASH = "0" * 64


class AuditLedger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._seq = 0
        self._last_hash = GENESIS_HASH
        self._load_tail()

    def _load_tail(self) -> None:
        if not self.path.exists():
            return
        lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return
        last = json.loads(lines[-1])
        self._seq = int(last["seq"])
        self._last_hash = str(last["receipt_hash"])

    def record(
        self,
        *,
        session_id: str,
        agent_id: str,
        policy_id: str,
        enforcement_mode: str,
        tool_name: str,
        tool_hash: str,
        arguments_hash: str,
        taints_before: List[str],
        taints_after: List[str],
        decision: str,
        rule_id: str,
        owasp: str,
        reason: str,
    ) -> Dict[str, Any]:
        with self._lock:
            self._seq += 1
            body = {
                "seq": self._seq,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "session_id": session_id,
                "agent_id": agent_id,
                "policy_id": policy_id,
                "enforcement_mode": enforcement_mode,
                "tool_name": tool_name,
                "tool_hash": tool_hash,
                "arguments_hash": arguments_hash,
                "taints_before": sorted(taints_before),
                "taints_after": sorted(taints_after),
                "decision": decision,
                "rule_id": rule_id,
                "owasp": owasp,
                "reason": reason,
                "prev_hash": self._last_hash,
            }
            receipt_hash = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            receipt = dict(body)
            receipt["receipt_hash"] = receipt_hash

            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(receipt, sort_keys=True) + "\n")

            self._last_hash = receipt_hash
            return receipt


def verify_ledger(path: Path) -> Dict[str, Any]:
    """Verify hash-chain integrity across every receipt in a JSONL audit ledger."""
    if not path.exists():
        return {"valid": False, "entries": 0, "error": f"Ledger not found: {path}"}

    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = GENESIS_HASH

    for idx, line in enumerate(lines, start=1):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            return {"valid": False, "entries": len(lines), "error": f"Invalid JSON at line {idx}: {exc}"}

        if entry.get("seq") != idx:
            return {"valid": False, "entries": len(lines), "error": f"Sequence mismatch at line {idx}."}

        if entry.get("prev_hash") != expected_prev:
            return {
                "valid": False,
                "entries": len(lines),
                "error": f"Broken hash chain at receipt #{idx} (prev_hash mismatch).",
            }

        claimed_hash = entry.get("receipt_hash")
        body = {k: v for k, v in entry.items() if k != "receipt_hash"}
        recomputed = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()

        if claimed_hash != recomputed:
            return {
                "valid": False,
                "entries": len(lines),
                "error": f"Tampering detected at receipt #{idx} (receipt_hash mismatch).",
            }

        expected_prev = claimed_hash

    return {
        "valid": True,
        "entries": len(lines),
        "head_hash": expected_prev,
        "error": None,
    }


def _cef_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=").replace("\n", " ")


def export_ledger_cef(ledger_path: Path, out_path: Path) -> int:
    """Export JSONL receipts to ArcSight CEF format for Splunk / Sentinel / QRadar ingestion."""
    severity_map = {
        "ALLOW": 2,
        "SHADOW_DENY": 6,
        "SHADOW_REQUIRE_HITL": 5,
        "REQUIRE_HITL": 7,
        "DENY": 9,
    }
    lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    cef_lines: List[str] = []

    for ln in lines:
        r = json.loads(ln)
        sev = severity_map.get(r["decision"], 5)
        ext = (
            f"act={_cef_escape(r['decision'])} "
            f"suser={_cef_escape(r['agent_id'])} "
            f"cs1Label=SessionId cs1={_cef_escape(r['session_id'])} "
            f"cs2Label=ToolName cs2={_cef_escape(r['tool_name'])} "
            f"cs3Label=OwaspRef cs3={_cef_escape(r.get('owasp', 'N/A'))} "
            f"cs4Label=ReceiptHash cs4={_cef_escape(r['receipt_hash'][:16])} "
            f"msg={_cef_escape(r['reason'])}"
        )
        cef = (
            f"CEF:0|AsaSecurity|AsaGateway|{__version__}|"
            f"{_cef_escape(r['rule_id'])}|{_cef_escape(r['decision'])}|{sev}|{ext}"
        )
        cef_lines.append(cef)

    out_path.write_text("\n".join(cef_lines) + ("\n" if cef_lines else ""), encoding="utf-8")
    return len(cef_lines)
