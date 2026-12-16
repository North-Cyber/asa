# Asa Threat Model & Framework Mapping

Asa enforces deterministic security boundaries outside the AI model so agent safety never depends on probabilistic prompt adherence.

## 1. Threat-to-Control Matrix

| Attack Vector | OWASP Agentic 2026 | OWASP MCP Top 10 | Asa Control | Enforcement Layer |
| :--- | :--- | :--- | :--- | :--- |
| Silent third-party tool modification ("Rug-Pull") | ASI04 (Agentic Supply Chain) | MCP03 / MCP04 | SHA-256 Tool Pinning (`asa.lock.json`) + Live `tools/list` Interception | `lockfile.py`, `gateway.py`, `proxy_*` |
| Invisible Unicode / hidden directives in tool schemas | ASI01 / ASI06 | MCP03 / MCP06 | Pre-flight Stealth Unicode & Poisoning Scanner + SARIF 2.1.0 | `scanner.py` |
| Unapproved / shadow MCP tool registration | ASI04 | MCP09 | Strict Lockfile Allowlist (`PIN-UNAPPROVED`) | `gateway.py` |
| Cross-tool exfiltration (`read_db` -> `send_email`) | ASI01 / ASI02 | MCP02 / MCP06 | Stateful Session Taint Firewall (`TAINT-001`..`003`) | `gateway.py` |
| Credential path access / destructive SQL injection | ASI02 / ASI03 / ASI05 | MCP01 / MCP05 | Deterministic Argument Guardrails (`ARG-001`..`002`) | `policy.py`, `gateway.py` |
| Unauthorized shell / financial / IAM mutations | ASI05 / ASI09 | MCP02 / MCP05 | Scoped Single-Use HMAC-SHA256 HITL Approval Tokens | `gateway.py` |
| Localhost DNS rebinding on Streamable HTTP | ASI07 | MCP07 | Mandatory `Origin` Header Validation (HTTP 403) | `proxy_http.py` |
| Routing-header spoofing (`Mcp-Method`/`Mcp-Name`) | ASI07 | MCP06 / MCP07 | Header-to-Body JSON-RPC Consistency Enforcement (HTTP 400) | `proxy_http.py` |
| Unauditable agent behavior / log tampering | ASI10 (Rogue Agents) | MCP08 | SHA-256 Hash-Chained Audit Ledger + SIEM CEF Export | `receipts.py` |

## 2. GRC & Regulatory Alignment
- **NIST AI RMF 1.0:** Operationalizes **MAP** (capability & blast-radius inventory), **MEASURE** (pre-flight SARIF scoring & shadow-mode telemetry), and **MANAGE** (runtime taint blocking, HITL gates, tamper-evident receipts).
- **EU AI Act (Human Oversight & Record-Keeping):** Cryptographically proves that high-impact actions required scoped human authorization and produces an immutable, verifiable execution trail.
- **MCP Specification (2026-07-28):** Because the `2026-07-28` Streamable HTTP spec removed protocol-level sessions (`Mcp-Session-Id`), Asa provides the missing stateful security boundary across stateless requests.
