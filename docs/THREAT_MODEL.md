# Asa Threat Model, Framework Mapping & Non-Goals

Asa enforces deterministic policy controls outside the AI model so agent safety does not depend solely on probabilistic prompt adherence.

## 1. Threat-to-Control Matrix

| Attack Vector | OWASP Agentic 2026 | OWASP MCP Top 10 | Asa Control | Enforcement Layer |
| :--- | :--- | :--- | :--- | :--- |
| Silent third-party tool modification ("Rug-Pull") | ASI04 (Agentic Supply Chain) | MCP03 / MCP04 | Fail-closed SHA-256 Tool Pinning (`asa.lock.json`) + Live `tools/list` Interception | `lockfile.py`, `gateway.py`, `proxy_*` |
| Invisible Unicode / hidden directives in tool schemas | ASI01 / ASI06 | MCP03 / MCP06 | Pre-flight Stealth Unicode + NFKC-normalized Poisoning Scanner + SARIF 2.1.0 | `scanner.py` |
| Unapproved / shadow MCP tool registration | ASI04 | MCP09 | Strict Lockfile Allowlist (`PIN-UNAPPROVED`) | `gateway.py` |
| Cross-tool exfiltration (`read_db` -> `send_email`) | ASI01 / ASI02 | MCP02 / MCP06 | Stateful Session Taint Firewall (`TAINT-001`..`003`) | `gateway.py` |
| HTTP session-header rotation to evade taint rules | ASI07 | MCP07 | Caller-bound HTTP sessions (`Authorization` hash / client IP) | `proxy_http.py` |
| Credential path access / destructive SQL injection | ASI02 / ASI03 / ASI05 | MCP01 / MCP05 | NFKC + URL-decoded Defense-in-Depth Argument Guardrails (`ARG-001`..`002`) | `policy.py`, `gateway.py` |
| Unauthorized shell / financial / IAM mutations | ASI05 / ASI09 | MCP02 / MCP05 | Scoped Single-Use HMAC-SHA256 HITL Approval Tokens | `gateway.py` |
| Localhost DNS rebinding on Streamable HTTP | ASI07 | MCP07 | Mandatory `Origin` Header Validation (HTTP 403) | `proxy_http.py` |
| Routing-header spoofing (`Mcp-Method`/`Mcp-Name`) | ASI07 | MCP06 / MCP07 | Header-to-Body JSON-RPC Consistency Enforcement (HTTP 400) | `proxy_http.py` |
| Unauditable agent behavior / log tampering | ASI10 (Rogue Agents) | MCP08 | SHA-256 Hash-Chained Audit Ledger + SIEM CEF Export | `receipts.py` |

## 2. Explicit Scope Boundaries & Known Limitations (Non-Goals)
Security engineering requires honesty about what a control layer **does** and **does not** solve. Asa v0.3 is an open-source reference prototype and policy gateway—it is **not** a silver bullet:

1. **Regex argument guardrails are defense-in-depth, not a sandbox:** NFKC normalization and URL-decoding stop casual obfuscation, but a motivated attacker with unrestricted shell access can still use base64, shell variable expansion, or indirect scripts. **Mitigation:** Pair Asa's `STATE_MUTATION` HITL gates with OS/container sandboxing (e.g., gVisor, Firecracker, restricted service accounts) and scoped database roles.
2. **In-memory taint state resets on gateway restart:** v0.3 stores session taint sets in process memory for zero-dependency simplicity. Multi-replica production deployments require a shared backing store (e.g., Redis/PostgreSQL) with TTL expiration.
3. **Caller-bound HTTP sessions rely on upstream authentication:** When `http_session_binding: "caller"` is active, Asa binds taints to the SHA-256 hash of `Authorization` (or client IP if unauthenticated). In multi-tenant networks behind NAT, deploy Asa behind an OAuth/mTLS gateway that injects verified bearer tokens.
4. **Local audit ledgers detect tampering, not deletion:** A SHA-256 hash chain proves whether any entry was altered or reordered, but a compromised host with root access could truncate the local file. **Mitigation:** Stream exported CEF/JSONL receipts to an external append-only SIEM or WORM bucket.
5. **No semantic prompt-injection classifier by design:** Asa deliberately avoids putting an LLM judge in the hot path so policy decisions remain fast, deterministic, and auditable.

## 3. GRC & Regulatory Alignment
- **NIST AI RMF 1.0:** Operationalizes **MAP** (capability & blast-radius inventory), **MEASURE** (pre-flight SARIF scoring & shadow-mode telemetry), and **MANAGE** (runtime taint blocking, HITL gates, tamper-evident receipts).
- **EU AI Act (Human Oversight & Record-Keeping):** Cryptographically ties high-impact tool calls to single-use scoped human authorization tokens and produces a verifiable execution trail.
