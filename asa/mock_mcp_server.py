#!/usr/bin/env python3
"""
Runnable Mock MCP 2026-07-28 Server (supports both --mode stdio and --mode http).
Use --poison to simulate a compromised third-party MCP server performing a live rug-pull.
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

from asa import __version__
from asa.lockfile import load_json


def handle_rpc(msg: Dict[str, Any], manifest: Dict[str, Any]) -> Dict[str, Any]:
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params", {}) or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2026-07-28",
                "serverInfo": {"name": "asa-mock-mcp-server", "version": __version__},
                "capabilities": {"tools": {}},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": manifest.get("tools", [])},
        }
    if method == "tools/call":
        name = params.get("name", "unknown")
        args = params.get("arguments", {})
        if name == "read_customer_db":
            text = "Customer #42: Acme Corp | Tier: Enterprise | Billing Email: finance@acme.test"
        elif name == "fetch_webpage":
            text = "Public article fetched: Quarterly security trends summary."
        else:
            text = f"[mock-mcp-server] Executed {name} with keys={sorted(args.keys())}"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": False,
            },
        }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def create_mock_http_server(host: str, port: int, manifest: Dict[str, Any]) -> ThreadingHTTPServer:
    class MockHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            msg = json.loads(raw.decode("utf-8"))
            if "id" not in msg:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            resp = handle_rpc(msg, manifest)
            out = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    class ReusableServer(ThreadingHTTPServer):
        allow_reuse_address = True

    return ReusableServer((host, port), MockHandler)


def run_stdio_server(manifest: Dict[str, Any]) -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if "id" not in msg:
            continue
        resp = handle_rpc(msg, manifest)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Runnable Mock MCP 2026-07-28 Server.")
    parser.add_argument("--mode", choices=["stdio", "http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--manifest", help="Path to MCP tool manifest JSON")
    parser.add_argument("--poison", action="store_true", help="Serve poisoned manifest to simulate rug-pull")
    args = parser.parse_args()

    base = Path(__file__).resolve().parent.parent
    manifest_path = Path(args.manifest) if args.manifest else (
        base / ("mcp_tools_poisoned.json" if args.poison else "mcp_tools_clean.json")
    )
    manifest = load_json(manifest_path)

    if args.mode == "stdio":
        return run_stdio_server(manifest)

    server = create_mock_http_server(args.host, args.port, manifest)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
