"""
Asa Stateful Runtime Enforcement Gateway (v0.3).
Intercepts MCP JSON-RPC 2.0 `tools/call` and `tools/list` messages and enforces:
  1. Cryptographic tool pinning (rug-pull protection)
  2. Normalized defense-in-depth argument guardrails (NFKC + URL-unquote)
  3. Stateful session taint firewall (blocks cross-tool attack chains)
  4. Scoped single-use HMAC-SHA256 human-in-the-loop (HITL) approval tokens
  5. Tamper-evident hash-chained compliance receipts
  6. Strict JSON-RPC 2.0 response compliance (extensions placed in result._meta["io.asa"])
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import unicodedata
from typing import Any, Callable, Dict, Optional, Set
from urllib.parse import unquote

from asa.lockfile import canonical_json, hash_tool, verify_manifest
from asa.policy import AsaPolicy
from asa.receipts import AuditLedger
from asa.scanner import scan_manifest


def hash_arguments(arguments: Dict[str, Any]) -> str:
    digest = hashlib.sha256(canonical_json(arguments).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def normalize_for_inspection(arguments: Dict[str, Any]) -> str:
    """
    Canonicalize arguments before guardrail matching:
      - NFKC Unicode normalization (defeats fullwidth/homoglyph tricks like '.ｓｓｈ')
      - Strip null bytes and invisible zero-width joiners
      - Double URL-unquote (defeats '%2e%2e%2f' and '%252e' encodings)
    """
    raw = canonical_json(arguments)
    norm = unicodedata.normalize("NFKC", raw)
    for ch in ("\x00", "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"):
        norm = norm.replace(ch, "")
    decoded = unquote(unquote(norm))
    return unicodedata.normalize("NFKC", decoded)


class AsaGateway:
    def __init__(
        self,
        *,
        policy: AsaPolicy,
        live_manifest: Dict[str, Any],
        lockfile: Dict[str, Any],
        ledger: AuditLedger,
        hitl_secret: Optional[bytes] = None,
        enforcement_mode: Optional[str] = None,
    ) -> None:
        self.policy = policy
        self.enforcement_mode = (enforcement_mode or policy.enforcement_mode).lower()
        self.live_tools: Dict[str, Dict[str, Any]] = {
            t["name"]: t for t in live_manifest.get("tools", [])
        }
        self.pinned_tools: Dict[str, Dict[str, Any]] = lockfile.get("tools", {})
        self.lockfile = lockfile
        self.ledger = ledger
        self._hitl_secret = hitl_secret or secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._sessions: Dict[str, Set[str]] = {}
        self._consumed_tokens: Set[str] = set()
        self._metrics: Dict[str, int] = {
            "total_calls": 0,
            "allowed": 0,
            "denied": 0,
            "require_hitl": 0,
            "shadow_alerts": 0,
            "rugpulls_blocked": 0,
            "protocol_violations": 0,
        }

    def update_live_tools(self, tools_list: list[Dict[str, Any]]) -> None:
        """Refresh the gateway's observed live tool definitions from a live tools/list response."""
        with self._lock:
            self.live_tools = {t["name"]: t for t in tools_list if "name" in t}

    def metrics_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "policy_id": self.policy.policy_id,
                "enforcement_mode": self.enforcement_mode,
                "http_session_binding": self.policy.http_session_binding,
                "active_sessions": len(self._sessions),
                "counters": dict(self._metrics),
            }

    def session_taints(self, session_id: str) -> Set[str]:
        with self._lock:
            return set(self._sessions.get(session_id, set()))

    def issue_hitl_token(self, session_id: str, tool_name: str, arguments: Dict[str, Any]) -> str:
        """
        Mint a cryptographic approval token bound strictly to one session,
        one tool name, and the exact hash of its arguments.
        """
        args_hash = hash_arguments(arguments)
        nonce = secrets.token_hex(8)
        payload = f"{session_id}|{tool_name}|{args_hash}|{nonce}".encode("utf-8")
        sig = hmac.new(self._hitl_secret, payload, hashlib.sha256).hexdigest()
        return f"{nonce}.{sig}"

    def _verify_hitl_token(
        self, token: Optional[str], session_id: str, tool_name: str, args_hash: str
    ) -> bool:
        if not token or "." not in token:
            return False
        with self._lock:
            if token in self._consumed_tokens:
                return False
            nonce, provided_sig = token.split(".", 1)
            payload = f"{session_id}|{tool_name}|{args_hash}|{nonce}".encode("utf-8")
            expected_sig = hmac.new(self._hitl_secret, payload, hashlib.sha256).hexdigest()
            if hmac.compare_digest(provided_sig, expected_sig):
                self._consumed_tokens.add(token)
                return True
            return False

    def record_protocol_violation(
        self, *, session_id: str, agent_id: str, rule_id: str, owasp: str, reason: str
    ) -> Dict[str, Any]:
        """Log transport-layer security violations (Origin spoofing, header spoofing, etc.)."""
        with self._lock:
            self._metrics["protocol_violations"] += 1
            self._metrics["denied"] += 1
        return self.ledger.record(
            session_id=session_id,
            agent_id=agent_id,
            policy_id=self.policy.policy_id,
            enforcement_mode=self.enforcement_mode,
            tool_name="<transport>",
            tool_hash="sha256:TRANSPORT",
            arguments_hash="sha256:NONE",
            taints_before=sorted(self.session_taints(session_id)),
            taints_after=sorted(self.session_taints(session_id)),
            decision="DENY",
            rule_id=rule_id,
            owasp=owasp,
            reason=reason,
        )

    def inspect_tools_list_response(
        self, response: Dict[str, Any], *, session_id: str, agent_id: str
    ) -> Dict[str, Any]:
        """
        Inspect an upstream MCP server's `tools/list` response before it reaches the AI model.
        Catches silent rug-pulls and hidden prompt-poisoning directives in flight.
        """
        result = response.get("result", {})
        tools = result.get("tools", [])
        if not isinstance(tools, list):
            return response

        self.update_live_tools(tools)
        manifest = {"tools": tools}
        pin_check = verify_manifest(manifest, self.lockfile)
        scan_check = scan_manifest(manifest, self.policy.tool_capabilities)
        critical_alerts = [a for a in scan_check["alerts"] if a["severity"] == "CRITICAL"]

        if (self.policy.require_lockfile and not pin_check["verified"]) or critical_alerts:
            reasons = []
            if not pin_check["verified"]:
                bad_tools = ", ".join(f"{f['tool']}({f['status']})" for f in pin_check["findings"])
                reasons.append(f"Lockfile mismatch: {bad_tools}")
            if critical_alerts:
                reasons.append(f"{len(critical_alerts)} critical poisoning alert(s)")
            detail = "; ".join(reasons)

            decision = "SHADOW_DENY" if self.enforcement_mode == "shadow" else "DENY"
            with self._lock:
                if decision == "DENY":
                    self._metrics["rugpulls_blocked"] += 1
                    self._metrics["denied"] += 1
                else:
                    self._metrics["shadow_alerts"] += 1

            receipt = self.ledger.record(
                session_id=session_id,
                agent_id=agent_id,
                policy_id=self.policy.policy_id,
                enforcement_mode=self.enforcement_mode,
                tool_name="<tools/list>",
                tool_hash="sha256:MANIFEST",
                arguments_hash="sha256:NONE",
                taints_before=sorted(self.session_taints(session_id)),
                taints_after=sorted(self.session_taints(session_id)),
                decision=decision,
                rule_id="TOOLS-LIST-INTEGRITY-FAIL",
                owasp="MCP03 / ASI04",
                reason=f"Blocked compromised tools/list response: {detail}",
            )

            if self.enforcement_mode == "enforce":
                return {
                    "jsonrpc": "2.0",
                    "id": response.get("id"),
                    "error": {
                        "code": -32003,
                        "message": f"ASA_DENY: Upstream tools/list failed integrity verification ({detail}).",
                        "data": {
                            "decision": "DENY",
                            "rule_id": "TOOLS-LIST-INTEGRITY-FAIL",
                            "owasp": "MCP03 / ASI04",
                            "receipt_seq": receipt["seq"],
                            "receipt_hash": receipt["receipt_hash"][:16],
                        },
                    },
                }

        return response

    def handle_mcp_call(
        self,
        request: Dict[str, Any],
        *,
        session_id: str,
        agent_id: str,
        hitl_token: Optional[str] = None,
        executor: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
    ) -> Dict[str, Any]:
        """
        Intercept and evaluate an MCP JSON-RPC 2.0 `tools/call` payload.
        Returns strictly compliant JSON-RPC 2.0 responses (metadata in result._meta["io.asa"]).
        """
        req_id = request.get("id")
        params = request.get("params", {})
        tool_name = params.get("name", "")
        arguments = params.get("arguments", {}) or {}
        args_hash = hash_arguments(arguments)
        taints_before = self.session_taints(session_id)

        with self._lock:
            self._metrics["total_calls"] += 1
            live_tool = self.live_tools.get(tool_name)
        live_hash = hash_tool(live_tool) if live_tool else "sha256:MISSING"
        tool_caps = set(self.policy.capabilities_for(tool_name))

        def finalize(
            decision: str,
            rule_id: str,
            owasp: str,
            reason: str,
            new_taints: Set[str],
            result: Any = None,
        ) -> Dict[str, Any]:
            effective_decision = decision
            should_execute = decision == "ALLOW"

            if decision in {"DENY", "REQUIRE_HITL"} and self.enforcement_mode == "shadow":
                effective_decision = f"SHADOW_{decision}"
                should_execute = True
                new_taints = set(taints_before) | tool_caps
                with self._lock:
                    self._metrics["shadow_alerts"] += 1
            else:
                with self._lock:
                    if decision == "ALLOW":
                        self._metrics["allowed"] += 1
                    elif decision == "DENY":
                        self._metrics["denied"] += 1
                        if rule_id == "PIN-RUGPULL-DETECTED":
                            self._metrics["rugpulls_blocked"] += 1
                    elif decision == "REQUIRE_HITL":
                        self._metrics["require_hitl"] += 1

            receipt = self.ledger.record(
                session_id=session_id,
                agent_id=agent_id,
                policy_id=self.policy.policy_id,
                enforcement_mode=self.enforcement_mode,
                tool_name=tool_name,
                tool_hash=live_hash,
                arguments_hash=args_hash,
                taints_before=sorted(taints_before),
                taints_after=sorted(new_taints),
                decision=effective_decision,
                rule_id=rule_id,
                owasp=owasp,
                reason=reason,
            )

            asa_meta = {
                "decision": effective_decision,
                "rule_id": rule_id,
                "owasp": owasp,
                "receipt_seq": receipt["seq"],
                "receipt_hash": receipt["receipt_hash"][:16],
            }

            if should_execute:
                with self._lock:
                    self._sessions[session_id] = set(new_taints)
                exec_output = result
                if exec_output is None and executor is not None:
                    exec_output = executor(tool_name, arguments)

                if (
                    isinstance(exec_output, dict)
                    and exec_output.get("jsonrpc") == "2.0"
                    and "error" in exec_output
                ):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": exec_output["error"],
                    }

                if isinstance(exec_output, dict):
                    res_obj = dict(exec_output)
                elif exec_output is None:
                    res_obj = {"status": "executed", "tool": tool_name}
                else:
                    res_obj = {"value": exec_output}

                meta_bucket = dict(res_obj.get("_meta", {})) if isinstance(res_obj.get("_meta"), dict) else {}
                meta_bucket["io.asa"] = asa_meta
                res_obj["_meta"] = meta_bucket

                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": res_obj,
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001 if decision == "DENY" else -32002,
                    "message": f"ASA_{decision}: {reason}",
                    "data": asa_meta,
                },
            }

        if live_tool is None:
            return finalize(
                "DENY", "CORE-UNKNOWN-TOOL", "MCP09",
                f"Tool '{tool_name}' is not registered.", taints_before,
            )

        if self.policy.require_lockfile:
            pinned = self.pinned_tools.get(tool_name)
            if not pinned:
                return finalize(
                    "DENY", "PIN-UNAPPROVED", "MCP09 / ASI04",
                    f"Tool '{tool_name}' is not pinned in asa.lock.json.", taints_before,
                )
            if pinned["sha256"] != live_hash:
                return finalize(
                    "DENY", "PIN-RUGPULL-DETECTED", "MCP03 / ASI04",
                    f"Tool '{tool_name}' hash mismatch! Definition changed after pinning.", taints_before,
                )

        inspected_args = normalize_for_inspection(arguments)
        for guard in self.policy.blocked_arg_patterns:
            if guard["regex"].search(inspected_args):
                return finalize(
                    "DENY", guard["id"], guard.get("owasp", "ASI02 / MCP05"),
                    guard["reason"], taints_before,
                )

        for rule in self.policy.taint_rules:
            req_taint = rule["if_session_has_taint"]
            target_cap = rule["and_tool_has_capability"]
            if req_taint in taints_before and target_cap in tool_caps:
                action = rule.get("action", "DENY")
                owasp = rule.get("owasp", "ASI01 / ASI02")
                if action == "DENY":
                    return finalize("DENY", rule["id"], owasp, rule["reason"], taints_before)
                if action == "REQUIRE_HITL":
                    if not self._verify_hitl_token(hitl_token, session_id, tool_name, args_hash):
                        return finalize("REQUIRE_HITL", rule["id"], owasp, rule["reason"], taints_before)

        needs_hitl = any(cap in self.policy.hitl_capabilities for cap in tool_caps)
        if needs_hitl:
            if not self._verify_hitl_token(hitl_token, session_id, tool_name, args_hash):
                return finalize(
                    "REQUIRE_HITL", "HITL-APPROVAL-REQUIRED", "ASI05 / ASI09",
                    f"Tool '{tool_name}' requires a valid scoped human approval token.", taints_before,
                )

        updated_taints = set(taints_before) | tool_caps
        return finalize(
            "ALLOW", "POLICY-ALLOW", "NONE",
            f"Tool '{tool_name}' approved under policy '{self.policy.policy_id}'.", updated_taints,
        )
