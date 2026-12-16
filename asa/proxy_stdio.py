"""
Live Transparent MCP stdio Proxy.
Wraps any local MCP server command (e.g., Claude Desktop / Cursor / Ollama tool server)
and intercepts newline-delimited JSON-RPC 2.0 traffic over stdin/stdout in real time.
"""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any, Dict, IO, List, Optional

from asa.gateway import AsaGateway


class AsaStdioProxy:
    """Bidirectional JSON-RPC 2.0 security proxy over stdio pipes."""

    def __init__(
        self,
        *,
        gateway: AsaGateway,
        upstream_cmd: List[str],
        session_id: str = "stdio-session-01",
        agent_id: str = "local-stdio-agent",
    ) -> None:
        self.gateway = gateway
        self.upstream_cmd = upstream_cmd
        self.session_id = session_id
        self.agent_id = agent_id

    def run(
        self,
        client_in: Optional[IO[str]] = None,
        client_out: Optional[IO[str]] = None,
    ) -> int:
        c_in = client_in or sys.stdin
        c_out = client_out or sys.stdout

        proc = subprocess.Popen(
            self.upstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None

        try:
            for raw_line in c_in:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                    c_out.write(json.dumps(err) + "\n")
                    c_out.flush()
                    continue

                response = self._handle_message(msg, proc.stdin, proc.stdout)
                if response is not None:
                    c_out.write(json.dumps(response) + "\n")
                    c_out.flush()
        finally:
            for stream in (proc.stdin, proc.stdout):
                try:
                    stream.close()
                except OSError:
                    pass
            proc.wait(timeout=5)
        return proc.returncode or 0

    def _roundtrip_upstream(
        self, msg: Dict[str, Any], up_in: IO[str], up_out: IO[str]
    ) -> Dict[str, Any]:
        up_in.write(json.dumps(msg) + "\n")
        up_in.flush()
        resp_line = up_out.readline()
        if not resp_line:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32099, "message": "Upstream MCP server closed connection."},
            }
        return json.loads(resp_line)

    def _handle_message(
        self, msg: Dict[str, Any], up_in: IO[str], up_out: IO[str]
    ) -> Optional[Dict[str, Any]]:
        method = msg.get("method", "")

        # Notification (no id): forward without expecting a response
        if "id" not in msg:
            up_in.write(json.dumps(msg) + "\n")
            up_in.flush()
            return None

        # Intercept tools/call through Asa's 5-stage stateful firewall
        if method == "tools/call":
            params = msg.get("params", {}) or {}
            meta = params.get("_meta", {}) or {}
            session_id = str(meta.get("io.asa/sessionId", self.session_id))
            agent_id = str(meta.get("io.asa/agentId", self.agent_id))
            hitl_token = meta.get("io.asa/hitlToken")

            def upstream_executor(_tool_name: str, _args: Dict[str, Any]) -> Any:
                up_resp = self._roundtrip_upstream(msg, up_in, up_out)
                return up_resp.get("result", up_resp)

            return self.gateway.handle_mcp_call(
                msg,
                session_id=session_id,
                agent_id=agent_id,
                hitl_token=hitl_token,
                executor=upstream_executor,
            )

        # Forward to upstream and inspect tools/list responses for rug-pulls
        up_resp = self._roundtrip_upstream(msg, up_in, up_out)
        if method == "tools/list":
            return self.gateway.inspect_tools_list_response(
                up_resp, session_id=self.session_id, agent_id=self.agent_id
            )
        return up_resp
