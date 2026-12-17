"""
Live MCP Streamable HTTP (Spec 2026-07-28) Security Proxy (v0.3).
Hardening features:
  - Drains Content-Length request bodies cleanly before early 403/400 responses
    so clients never hit TCP RST races on unread receive buffers
  - Origin validation (HTTP 403) to block DNS rebinding attacks
  - Rejects legacy GET/DELETE on /mcp with HTTP 405 (per MCP 2026-07-28)
  - Verifies Mcp-Method and Mcp-Name headers match JSON-RPC body (HTTP 400)
  - Caller-bound HTTP sessions by default (hashes Authorization bearer or client IP
    so untrusted callers cannot evade taint rules by rotating X-Asa-Session-Id)
  - Live `tools/list` integrity inspection + upstream error passthrough
  - /healthz and /asa/metrics telemetry endpoints
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Tuple
from urllib.parse import urlparse

from asa import __version__
from asa.gateway import AsaGateway


def _origin_is_allowed(origin: str, allowed_prefixes: list[str]) -> bool:
    """Validate Origin header against allowed scheme+host prefixes."""
    parsed = urlparse(origin)
    if not parsed.scheme or not parsed.hostname:
        return False
    base = f"{parsed.scheme.lower()}://{parsed.hostname.lower()}"
    full = f"{base}:{parsed.port}" if parsed.port else base
    for allowed in allowed_prefixes:
        a = allowed.rstrip("/").lower()
        if full == a or base == a:
            return True
    return False


def derive_http_session_id(
    binding_mode: str, headers: Any, client_ip: str
) -> str:
    """
    Derive the taint-tracking session ID according to policy.http_session_binding:
      - 'caller' (default, hardened): binds to SHA-256(Authorization) if present,
        otherwise binds to client IP. Prevents attackers from clearing session taints
        by spoofing a fresh X-Asa-Session-Id header.
      - 'global': shares one taint bucket across the proxy instance (single-tenant local use).
      - 'header': trusts X-Asa-Session-Id (only safe behind an authenticated API gateway).
    """
    if binding_mode == "global":
        return "http-global-session"
    if binding_mode == "header":
        return headers.get("X-Asa-Session-Id", f"ip:{client_ip}")

    auth = headers.get("Authorization")
    if auth:
        auth_fp = hashlib.sha256(auth.encode("utf-8")).hexdigest()[:16]
        return f"auth:{auth_fp}"
    return f"ip:{client_ip}"


def create_http_proxy_server(
    *,
    host: str,
    port: int,
    upstream_url: str,
    gateway: AsaGateway,
    timeout_sec: float = 15.0,
) -> ThreadingHTTPServer:
    """Instantiate a threaded MCP 2026-07-28 Streamable HTTP proxy server."""

    class AsaHttpProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Asa-Gateway", __version__)
            self.end_headers()
            self.wfile.write(raw)

        def _send_empty(self, status: int) -> None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("X-Asa-Gateway", __version__)
            self.end_headers()

        def _forward_upstream(self, raw_body: bytes, incoming_headers: Dict[str, str]) -> Tuple[int, bytes]:
            req = urllib.request.Request(upstream_url, data=raw_body, method="POST")
            req.add_header("Content-Type", "application/json")
            req.add_header("Accept", "application/json, text/event-stream")
            for hdr in ("MCP-Protocol-Version", "Mcp-Method", "Mcp-Name", "Authorization"):
                val = incoming_headers.get(hdr)
                if val:
                    req.add_header(hdr, val)
            try:
                with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as err:
                code, body = err.code, err.read()
                err.close()
                return code, body

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok", "service": "asa-http-proxy", "version": __version__})
                return
            if self.path == "/asa/metrics":
                self._send_json(200, gateway.metrics_snapshot())
                return
            self._send_json(
                405,
                {
                    "jsonrpc": "2.0",
                    "error": {
                        "code": -32000,
                        "message": "Method Not Allowed: MCP 2026-07-28 Streamable HTTP requires POST.",
                    },
                },
            )

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_json(
                405,
                {
                    "jsonrpc": "2.0",
                    "error": {
                        "code": -32000,
                        "message": "Method Not Allowed: MCP 2026-07-28 is stateless (sessions removed).",
                    },
                },
            )

        def do_POST(self) -> None:  # noqa: N802
            client_ip = self.client_address[0] if self.client_address else "unknown"
            session_id = derive_http_session_id(gateway.policy.http_session_binding, self.headers, client_ip)
            agent_id = self.headers.get("X-Asa-Agent-Id", "http-agent")
            hitl_token = self.headers.get("X-Asa-Hitl-Token")

            # Drain incoming request body upfront so early 403/400 responses never trigger TCP RST
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b""

            # 1. MCP 2026-07-28 Security Requirement: Origin Validation (DNS Rebinding Defense)
            origin = self.headers.get("Origin")
            if origin and not _origin_is_allowed(origin, gateway.policy.allowed_origins):
                receipt = gateway.record_protocol_violation(
                    session_id=session_id,
                    agent_id=agent_id,
                    rule_id="MCP-ORIGIN-DNS-REBINDING",
                    owasp="ASI07 / MCP07",
                    reason=f"Rejected untrusted Origin header '{origin}' (DNS rebinding protection).",
                )
                self._send_json(
                    403,
                    {
                        "jsonrpc": "2.0",
                        "error": {
                            "code": -32003,
                            "message": f"ASA_DENY: Forbidden Origin '{origin}'.",
                            "data": {
                                "decision": "DENY",
                                "rule_id": "MCP-ORIGIN-DNS-REBINDING",
                                "receipt_seq": receipt["seq"],
                            },
                        },
                    },
                )
                return

            # 2. Parse JSON-RPC Body
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(
                    400,
                    {"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error: invalid JSON."}},
                )
                return

            method = payload.get("method", "")
            params = payload.get("params", {}) or {}
            req_id = payload.get("id")

            # 3. MCP 2026-07-28 Header-to-Body Integrity Check (Anti-Spoofing)
            hdr_method = self.headers.get("Mcp-Method")
            if hdr_method and hdr_method != method:
                receipt = gateway.record_protocol_violation(
                    session_id=session_id,
                    agent_id=agent_id,
                    rule_id="MCP-HEADER-METHOD-MISMATCH",
                    owasp="ASI07 / MCP06",
                    reason=f"Mcp-Method header '{hdr_method}' does not match JSON-RPC method '{method}'.",
                )
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32600,
                            "message": "ASA_DENY: Mcp-Method header mismatch with JSON-RPC body.",
                            "data": {
                                "decision": "DENY",
                                "rule_id": "MCP-HEADER-METHOD-MISMATCH",
                                "receipt_seq": receipt["seq"],
                            },
                        },
                    },
                )
                return

            hdr_name = self.headers.get("Mcp-Name")
            body_name = params.get("name")
            if hdr_name and body_name and hdr_name != body_name:
                receipt = gateway.record_protocol_violation(
                    session_id=session_id,
                    agent_id=agent_id,
                    rule_id="MCP-HEADER-NAME-MISMATCH",
                    owasp="ASI07 / MCP06",
                    reason=f"Mcp-Name header '{hdr_name}' does not match params.name '{body_name}'.",
                )
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32600,
                            "message": "ASA_DENY: Mcp-Name header mismatch with JSON-RPC body.",
                            "data": {
                                "decision": "DENY",
                                "rule_id": "MCP-HEADER-NAME-MISMATCH",
                                "receipt_seq": receipt["seq"],
                            },
                        },
                    },
                )
                return

            hdr_dict = {k: v for k, v in self.headers.items()}

            # 4. Notifications (no id) -> forward and return 202 Accepted
            if "id" not in payload:
                self._forward_upstream(raw_body, hdr_dict)
                self._send_empty(202)
                return

            # 5. Intercept tools/call through Asa's 5-Stage Firewall
            if method == "tools/call":
                def upstream_executor(_tool_name: str, _args: Dict[str, Any]) -> Any:
                    _status, up_bytes = self._forward_upstream(raw_body, hdr_dict)
                    up_json = json.loads(up_bytes.decode("utf-8"))
                    if "error" in up_json:
                        return up_json
                    return up_json.get("result", up_json)

                decision_resp = gateway.handle_mcp_call(
                    payload,
                    session_id=session_id,
                    agent_id=agent_id,
                    hitl_token=hitl_token,
                    executor=upstream_executor,
                )
                self._send_json(200, decision_resp)
                return

            # 6. Intercept tools/list responses to catch silent rug-pulls & stealth Unicode
            status, up_bytes = self._forward_upstream(raw_body, hdr_dict)
            if method == "tools/list" and status == 200:
                try:
                    up_json = json.loads(up_bytes.decode("utf-8"))
                    checked = gateway.inspect_tools_list_response(
                        up_json, session_id=session_id, agent_id=agent_id
                    )
                    self._send_json(200, checked)
                    return
                except json.JSONDecodeError:
                    pass

            # 7. Passthrough for initialize / ping / other MCP methods
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(up_bytes)))
            self.send_header("X-Asa-Gateway", __version__)
            self.end_headers()
            self.wfile.write(up_bytes)

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True

    return ReusableThreadingHTTPServer((host, port), AsaHttpProxyHandler)
