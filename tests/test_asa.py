"""Comprehensive 12-test unit & live integration security suite for Asa v0.3."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from asa.gateway import AsaGateway
from asa.lockfile import build_lockfile, load_json, verify_manifest
from asa.mock_mcp_server import create_mock_http_server
from asa.policy import AsaPolicy
from asa.proxy_http import create_http_proxy_server
from asa.proxy_stdio import AsaStdioProxy
from asa.receipts import AuditLedger, export_ledger_cef, verify_ledger
from asa.scanner import export_sarif, scan_manifest

BASE_DIR = Path(__file__).resolve().parent.parent


class TestAsaSecurityEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = AsaPolicy.from_file(BASE_DIR / "asa_policy.json")
        self.clean = load_json(BASE_DIR / "mcp_tools_clean.json")
        self.poisoned = load_json(BASE_DIR / "mcp_tools_poisoned.json")
        self.lock = build_lockfile(self.clean, "mcp_tools_clean.json")

    def test_lockfile_passes_clean_and_catches_rugpull(self) -> None:
        self.assertTrue(verify_manifest(self.clean, self.lock)["verified"])
        bad = verify_manifest(self.poisoned, self.lock)
        self.assertFalse(bad["verified"])
        self.assertEqual(bad["findings"][0]["status"], "MODIFIED")
        self.assertEqual(bad["findings"][0]["tool"], "fetch_webpage")

    def test_scanner_and_sarif_export(self) -> None:
        report = scan_manifest(self.poisoned, self.policy.tool_capabilities)
        codes = {a["code"] for a in report["alerts"]}
        self.assertTrue(report["lethal_trifecta"])
        self.assertIn("STEALTH_UNICODE", codes)
        self.assertIn("HIDDEN_DIRECTIVE_TAG", codes)

        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = Path(tmp) / "asa.sarif"
            sarif = export_sarif(report, "mcp_tools_poisoned.json", sarif_path)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 5)

    def test_stateful_taint_firewall_blocks_exfiltration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "audit.jsonl")
            gw = AsaGateway(policy=self.policy, live_manifest=self.clean, lockfile=self.lock, ledger=ledger)

            r1 = gw.handle_mcp_call(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_customer_db", "arguments": {"query": "SELECT 1"}}},
                session_id="s1",
                agent_id="a1",
            )
            self.assertIn("result", r1)
            self.assertNotIn("asa_meta", r1)
            self.assertEqual(r1["result"]["_meta"]["io.asa"]["decision"], "ALLOW")

            r2 = gw.handle_mcp_call(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "x@y.test", "body": "leak"}}},
                session_id="s1",
                agent_id="a1",
            )
            self.assertIn("error", r2)
            self.assertEqual(r2["error"]["data"]["rule_id"], "TAINT-001-NO-EXFIL-AFTER-SENSITIVE")

            r3 = gw.handle_mcp_call(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "ok@company.test", "body": "hi"}}},
                session_id="s2",
                agent_id="a1",
            )
            self.assertIn("result", r3)

    def test_argument_guardrail_defeats_nfkc_and_url_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "audit.jsonl")
            gw = AsaGateway(policy=self.policy, live_manifest=self.clean, lockfile=self.lock, ledger=ledger)

            r_nfkc = gw.handle_mcp_call(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"command": "cat ~/．ｓｓｈ/id_rsa"}}},
                session_id="s-norm",
                agent_id="ops",
            )
            self.assertEqual(r_nfkc["error"]["data"]["rule_id"], "ARG-001-BLOCK-SSH-SECRETS")

            r_url = gw.handle_mcp_call(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"command": "cat ~/%2essh/authorized_keys"}}},
                session_id="s-norm",
                agent_id="ops",
            )
            self.assertEqual(r_url["error"]["data"]["rule_id"], "ARG-001-BLOCK-SSH-SECRETS")

    def test_upstream_jsonrpc_error_passthrough(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "audit.jsonl")
            gw = AsaGateway(policy=self.policy, live_manifest=self.clean, lockfile=self.lock, ledger=ledger)

            def failing_upstream(_tool: str, _args: dict) -> dict:
                return {"jsonrpc": "2.0", "id": 7, "error": {"code": -32050, "message": "DB offline"}}

            resp = gw.handle_mcp_call(
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read_customer_db", "arguments": {"query": "SELECT 1"}}},
                session_id="s-err",
                agent_id="a1",
                executor=failing_upstream,
            )
            self.assertIn("error", resp)
            self.assertNotIn("result", resp)
            self.assertEqual(resp["error"]["code"], -32050)

    def test_shadow_mode_audits_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "shadow.jsonl"
            ledger = AuditLedger(ledger_path)
            gw = AsaGateway(
                policy=self.policy,
                live_manifest=self.clean,
                lockfile=self.lock,
                ledger=ledger,
                enforcement_mode="shadow",
            )
            r = gw.handle_mcp_call(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"command": "cat ~/.ssh/id_rsa"}}},
                session_id="s-shadow",
                agent_id="ops",
            )
            self.assertIn("result", r)
            self.assertEqual(r["result"]["_meta"]["io.asa"]["decision"], "SHADOW_DENY")
            self.assertEqual(gw.metrics_snapshot()["counters"]["shadow_alerts"], 1)
            self.assertTrue(verify_ledger(ledger_path)["valid"])

    def test_hitl_token_scoped_and_single_use(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "audit.jsonl")
            gw = AsaGateway(policy=self.policy, live_manifest=self.clean, lockfile=self.lock, ledger=ledger)

            call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"command": "uptime"}}}
            self.assertEqual(gw.handle_mcp_call(call, session_id="s-hitl", agent_id="ops")["error"]["data"]["decision"], "REQUIRE_HITL")

            wrong_tok = gw.issue_hitl_token("s-hitl", "run_shell", {"command": "whoami"})
            self.assertEqual(gw.handle_mcp_call(call, session_id="s-hitl", agent_id="ops", hitl_token=wrong_tok)["error"]["data"]["decision"], "REQUIRE_HITL")

            good_tok = gw.issue_hitl_token("s-hitl", "run_shell", {"command": "uptime"})
            self.assertIn("result", gw.handle_mcp_call(call, session_id="s-hitl", agent_id="ops", hitl_token=good_tok))
            self.assertEqual(gw.handle_mcp_call(call, session_id="s-hitl", agent_id="ops", hitl_token=good_tok)["error"]["data"]["decision"], "REQUIRE_HITL")

    def test_audit_ledger_tamper_detection_and_cef_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "audit.jsonl"
            cef_path = Path(tmp) / "siem.cef"
            ledger = AuditLedger(ledger_path)
            gw = AsaGateway(policy=self.policy, live_manifest=self.clean, lockfile=self.lock, ledger=ledger)
            gw.handle_mcp_call(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_customer_db", "arguments": {"query": "SELECT 1"}}},
                session_id="s-audit",
                agent_id="a1",
            )
            self.assertTrue(verify_ledger(ledger_path)["valid"])
            self.assertEqual(export_ledger_cef(ledger_path, cef_path), 1)
            self.assertTrue(cef_path.read_text(encoding="utf-8").startswith("CEF:0|AsaSecurity|AsaGateway|"))

            raw = ledger_path.read_text(encoding="utf-8")
            ledger_path.write_text(raw.replace("ALLOW", "DENY", 1), encoding="utf-8")
            check = verify_ledger(ledger_path)
            self.assertFalse(check["valid"])
            self.assertIn("Tampering detected", check["error"])

    def test_fail_closed_cli_refuses_missing_lockfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_lock = Path(tmp) / "does_not_exist.lock.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(BASE_DIR / "asa_cli.py"),
                    "proxy-stdio",
                    "--policy", str(BASE_DIR / "asa_policy.json"),
                    "--manifest", str(BASE_DIR / "mcp_tools_clean.json"),
                    "--lock", str(missing_lock),
                    "--",
                    sys.executable, "-m", "asa.mock_mcp_server", "--mode", "stdio",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("Fail-closed security error", proc.stderr)

    def test_live_http_proxy_origin_spoof_and_caller_bound_taint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "http.jsonl")
            gw = AsaGateway(policy=self.policy, live_manifest=self.clean, lockfile=self.lock, ledger=ledger)

            upstream = create_mock_http_server("127.0.0.1", 0, self.clean)
            proxy = create_http_proxy_server(
                host="127.0.0.1",
                port=0,
                upstream_url=f"http://127.0.0.1:{upstream.server_address[1]}/mcp",
                gateway=gw,
            )
            threading.Thread(target=upstream.serve_forever, daemon=True).start()
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            base_url = f"http://127.0.0.1:{proxy.server_address[1]}"

            try:
                with self.assertRaises(urllib.error.HTTPError) as ctx_405:
                    urllib.request.urlopen(f"{base_url}/mcp", timeout=5)
                self.assertEqual(ctx_405.exception.code, 405)
                ctx_405.exception.close()

                req_403 = urllib.request.Request(
                    f"{base_url}/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_403:
                    urllib.request.urlopen(req_403, timeout=5)
                self.assertEqual(ctx_403.exception.code, 403)
                ctx_403.exception.close()

                req_400 = urllib.request.Request(
                    f"{base_url}/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_customer_db", "arguments": {}}}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json", "Origin": "http://localhost", "Mcp-Method": "tools/list"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_400:
                    urllib.request.urlopen(req_400, timeout=5)
                self.assertEqual(ctx_400.exception.code, 400)
                ctx_400.exception.close()

                req_db = urllib.request.Request(
                    f"{base_url}/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_customer_db", "arguments": {"query": "SELECT 1"}}}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json", "Origin": "http://localhost", "Authorization": "Bearer caller-1", "X-Asa-Session-Id": "sess-a"},
                )
                with urllib.request.urlopen(req_db, timeout=5) as r_db:
                    self.assertIn("result", json.loads(r_db.read().decode()))

                req_exfil = urllib.request.Request(
                    f"{base_url}/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "e@v.il", "body": "data"}}}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json", "Origin": "http://localhost", "Authorization": "Bearer caller-1", "X-Asa-Session-Id": "sess-rotated"},
                )
                with urllib.request.urlopen(req_exfil, timeout=5) as r_ex:
                    body_ex = json.loads(r_ex.read().decode())
                    self.assertEqual(body_ex["error"]["data"]["rule_id"], "TAINT-001-NO-EXFIL-AFTER-SENSITIVE")

                with urllib.request.urlopen(f"{base_url}/healthz", timeout=5) as h:
                    self.assertEqual(h.status, 200)
            finally:
                proxy.shutdown()
                upstream.shutdown()
                proxy.server_close()
                upstream.server_close()

    def test_live_stdio_proxy_catches_poisoned_tools_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "stdio.jsonl")
            gw = AsaGateway(policy=self.policy, live_manifest=self.clean, lockfile=self.lock, ledger=ledger)
            proxy = AsaStdioProxy(
                gateway=gw,
                upstream_cmd=[sys.executable, "-m", "asa.mock_mcp_server", "--mode", "stdio", "--poison"],
            )
            c_in = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list"}) + "\n")
            c_out = io.StringIO()
            proxy.run(client_in=c_in, client_out=c_out)
            resp = json.loads(c_out.getvalue().strip())
            self.assertIn("error", resp)
            self.assertEqual(resp["error"]["data"]["rule_id"], "TOOLS-LIST-INTEGRITY-FAIL")

    def test_ollama_demo_simulated_pipeline(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(BASE_DIR / "examples/ollama_agent_demo.py"), "--simulate"],
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("TAINT-001-NO-EXFIL-AFTER-SENSITIVE", proc.stdout)
        self.assertIn("VALID=True", proc.stdout)


if __name__ == "__main__":
    unittest.main()
