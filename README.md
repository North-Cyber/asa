# Asa â€” Open-Source Agentic Policy Engine & MCP Runtime Gateway (v0.3)

[![Asa Security CI](https://github.com/North-Cyber/asa/actions/workflows/ci.yml/badge.svg)](https://github.com/North-Cyber/asa/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/asa-gateway.svg)](https://pypi.org/project/asa-gateway/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10--3.14-brightgreen.svg)]()
[![MCP Spec](https://img.shields.io/badge/MCP-2026--07--28-purple.svg)]()
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-teal.svg)]()

**Asa** is a zero-dependency, vendor-neutral policy engine and runtime security gateway for autonomous AI agents. Think of it as **Open Policy Agent (OPA) meets a Stateful Session Firewall**, built natively for the **MCP 2026-07-28** specification (**Streamable HTTP** and **stdio**).

---

## Why Asa Exists
Traditional IAM evaluates one API call at a time. Autonomous AI agents break that assumption because a prompt-injected agent can chain individually allowed tools inside one session (`read_customer_db` -> `send_email`) to exfiltrate dataâ€”or get hijacked by a third-party MCP server that silently modifies a tool description after approval ("rug-pull").

Asa enforces deterministic controls **outside the LLM** so safety never relies on hoping a model obeys its system prompt:

1. **Fail-Closed Cryptographic Tool Pinning (`asa.lock.json`)** â€” SHA-256 pins every approved tool's name, description, and JSON schema, blocking live `tools/list` rug-pulls and unapproved shadow tools.
2. **Stateful Session Taint Firewall (`asa_policy.json`)** â€” Tracks capability taints across stateless MCP 2026-07-28 calls (`SENSITIVE_DATA` / `UNTRUSTED_INPUT` -> blocks `EXTERNAL_EGRESS` or `STATE_MUTATION`), with caller-bound HTTP sessions so untrusted clients cannot dodge taints by rotating headers.
3. **Scoped Single-Use HITL Approval Tokens** â€” High-impact tools require an HMAC-SHA256 token bound to `(session_id, tool_name, arguments_hash, nonce)`â€”unreplayable and invalid if a single argument character changes.
4. **Live Transparent MCP Proxies (HTTP + stdio)** â€” Strict JSON-RPC 2.0 compliance (Asa metadata in `result._meta["io.asa"]`), `Origin` DNS-rebinding defense (`403`), `Mcp-Method`/`Mcp-Name` anti-spoofing (`400`), stateless `405` on legacy `GET`/`DELETE`, `--mode shadow` rollout auditing, and `/healthz` + `/asa/metrics`.
5. **Pre-Flight Scanner + SARIF 2.1.0 + SIEM CEF** â€” Catches invisible zero-width/bidi Unicode, NFKC-obfuscated poisoning directives, and the **Lethal Trifecta**, exporting SARIF directly to GitHub Code Scanning and hash-chained audit receipts to Splunk/Sentinel/QRadar.

---

## 60-Second Quickstart (Zero Dependencies â€” Python 3.10â€“3.14)

```powershell
# 1. Run the live end-to-end HTTP + stdio network proxy proof
py asa_cli.py live-test

# 2. Run a live AI agent through Asa's stdio proxy (works with local Ollama or --simulate)
py examples/ollama_agent_demo.py --simulate
# Or with a real local Ollama model:
# py examples/ollama_agent_demo.py --model llama3.2

# 3. Run the full automated unit + integration security suite (12 tests)
py -W error::ResourceWarning -m unittest discover -s tests -v

# 4. Scan a manifest and export SARIF 2.1.0
py asa_cli.py scan mcp_tools_poisoned.json --sarif-out asa-results.sarif
```

---

## Drop-In Integrations

### 1. Use Asa as a GitHub Action in Any Repo
```yaml
- uses: North-Cyber/asa@v0.3.0
  with:
    manifest: mcp_tools_clean.json
    policy: asa_policy.json
    lockfile: asa.lock.json
    sarif-output: asa-results.sarif
```

### 2. Wrap Any Local MCP Server in Claude Desktop
First pin your approved tool manifest (`py asa_cli.py lock mcp_tools_clean.json --out asa.lock.json`), then drop `examples/claude_desktop_config.json` into your Claude Desktop config:
```json
{
  "mcpServers": {
    "asa-protected-tools": {
      "command": "py",
      "args": [
        "C:\\Users\\YOUR_USER\\asa\\asa\\asa_cli.py",
        "proxy-stdio",
        "--policy", "C:\\Users\\YOUR_USER\\asa\\asa\\asa_policy.json",
        "--manifest", "C:\\Users\\YOUR_USER\\asa\\asa\\mcp_tools_clean.json",
        "--lock", "C:\\Users\\YOUR_USER\\asa\\asa\\asa.lock.json",
        "--ledger", "C:\\Users\\YOUR_USER\\asa\\asa\\claude_audit.jsonl",
        "--",
        "py", "-m", "asa.mock_mcp_server", "--mode", "stdio"
      ]
    }
  }
}
```

### 3. Install via pip
```bash
pip install asa-gateway
```

---

## Documentation & Honest Security Scope
- **[Threat Model, OWASP Mapping & Explicit Non-Goals](docs/THREAT_MODEL.md)** â€” Covers what Asa enforces, where it maps to **OWASP Agentic 2026**, **OWASP MCP Top 10**, **NIST AI RMF 1.0**, and **EU AI Act**, and what it intentionally does **not** replace (OS sandboxing, OAuth/mTLS identity, remote WORM log storage).
- **[Architecture Guide](docs/ARCHITECTURE.md)**
- **[Security Policy](SECURITY.md)** & **[Contributing Guide](CONTRIBUTING.md)**

## License
Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE).

