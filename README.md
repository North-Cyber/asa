# Asa â€” Open-Source Agentic Policy Engine & MCP Runtime Gateway (v0.2)

[![Asa Security CI](https://github.com/North-Cyber/asa/actions/workflows/ci.yml/badge.svg)](https://github.com/North-Cyber/asa/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)]()
[![MCP Spec](https://img.shields.io/badge/MCP-2026--07--28-purple.svg)]()
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-teal.svg)]()

**Asa** is a zero-dependency, vendor-neutral policy engine and runtime security gateway for autonomous AI agents. Think of it as **Open Policy Agent (OPA) meets a Stateful Session Firewall**, built natively for the **MCP 2026-07-28** specification (both **Streamable HTTP** and **stdio** transports).

---

## Why Asa Exists
The **2026-07-28 MCP specification** standardized stateless Streamable HTTP and stdio transports, solving how AI agents connect to enterprise toolsâ€”but removing protocol-level sessions left a massive security gap. Traditional IAM checks one API call at a time, which fails when a prompt-injected agent chains individually allowed tools (`read_customer_db` -> `send_email`) to exfiltrate data, or when a third-party MCP server silently alters a tool description ("rug-pull").

Asa enforces deterministic security controls **outside the LLM** so safety never depends on hoping the model behaves:

1. **Live Transparent MCP Proxies (HTTP + stdio)** â€” Enforces MCP `2026-07-28` transport hardening (`Origin` DNS-rebinding protection -> `403`, `Mcp-Method`/`Mcp-Name` anti-spoofing -> `400`, stateless `405` on legacy `GET`/`DELETE`, live `tools/list` rug-pull interception, and `/healthz` + `/asa/metrics`).
2. **Cryptographic Tool Pinning (`asa.lock.json`)** â€” SHA-256 hashes every approved tool's name, description, and input schema to catch silent rug-pulls and unapproved shadow tools.
3. **Pre-Flight Poisoning & Blast-Radius Scanner + SARIF 2.1.0** â€” Detects invisible zero-width/bidi Unicode characters, hidden override directives, and the **Lethal Trifecta** (`UNTRUSTED_INPUT` + `SENSITIVE_DATA` + `EXTERNAL_EGRESS`), with GitHub Security tab SARIF output.
4. **Stateful Session Taint Firewall (`asa_policy.json`)** â€” Tracks capability taints per session across stateless MCP calls and blocks toxic cross-tool exfiltration or mutation chains.
5. **Scoped Single-Use HITL Approval Tokens** â€” Requires an HMAC-SHA256 approval token cryptographically bound to `(session_id, tool_name, arguments_hash, nonce)` for high-impact actions.
6. **Tamper-Evident Audit Ledger + SIEM CEF Export** â€” Writes every decision to a SHA-256 hash-chained `.jsonl` ledger verifiable via `asa audit-verify` and exportable to Splunk/Sentinel/QRadar via ArcSight CEF.
7. **Enterprise Rollout Shadow Mode** â€” Run `--mode shadow` to audit production agent traffic safely before switching to `--mode enforce`.

---

## 60-Second Quickstart (Zero Dependencies â€” Python 3.10+)

```powershell
# 1. Run the LIVE end-to-end HTTP + stdio network proxy proof
py asa_cli.py live-test

# 2. Run the 6-step in-process attack & defense simulation
py asa_cli.py demo

# 3. Run the full automated unit + integration security test suite
py -m unittest discover -s tests -v

# 4. Scan a poisoned MCP manifest and export SARIF 2.1.0 for GitHub Security
py asa_cli.py scan mcp_tools_poisoned.json --sarif-out asa-results.sarif

# 5. Verify tamper-evident compliance receipts and export SIEM CEF
py asa_cli.py audit-verify asa_live_audit.jsonl
py asa_cli.py audit-export asa_live_audit.jsonl --out asa_siem.cef
```
*(On macOS/Linux, use `python3` instead of `py`. Or run `pip install -e .` to install the global `asa` command.)*

### Run Asa as a Live Proxy in Front of Any MCP Server
```powershell
# Streamable HTTP proxy (enforce or shadow mode)
py asa_cli.py proxy-http --host 127.0.0.1 --port 8787 --upstream http://127.0.0.1:8788/mcp --mode enforce

# Local stdio subprocess wrapper
py asa_cli.py proxy-stdio -- py -m asa.mock_mcp_server --mode stdio
```

---

## Documentation & Standards
- **[Threat Model & OWASP Mapping](docs/THREAT_MODEL.md)** â€” Maps every Asa control to **OWASP Top 10 for Agentic Applications (2026)**, **OWASP MCP Top 10**, **NIST AI RMF 1.0**, and **EU AI Act** auditability.
- **[Architecture Guide](docs/ARCHITECTURE.md)** â€” Packet-by-packet breakdown of the proxy and 5-stage gateway.
- **[Security Policy](SECURITY.md)** & **[Contributing Guide](CONTRIBUTING.md)**.

## License
Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE).

