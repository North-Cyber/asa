# Asa Architecture Guide (Plain English)

## How a Tool Call Flows Through Asa (v0.3)

```text
  AI Agent (Claude Desktop / Cursor / Ollama / Enterprise Agent)
        |
        |  MCP 2026-07-28 (Streamable HTTP POST or stdio JSON-RPC)
        v
+-------------------------------------------------------------------+
|               ASA TRANSPORT PROXY (HTTP / stdio)                  |
|  - Fail-closed startup: requires pinned `asa.lock.json`           |
|  - HTTP Origin Validation -> 403 Forbidden (DNS rebinding guard)  |
|  - HTTP Mcp-Method & Mcp-Name == JSON-RPC body check -> 400       |
|  - Caller-bound HTTP sessions (prevents X-Asa-Session-Id evasion) |
|  - Live `tools/list` integrity & stealth-Unicode inspection       |
+-------------------------------------------------------------------+
        |
        v
+-------------------------------------------------------------------+
|             ASA 5-STAGE RUNTIME GATEWAY (gateway.py)              |
|  Stage 1: Cryptographic Pinning (`asa.lock.json` SHA-256 check)   |
|  Stage 2: Normalized Defense-in-Depth Argument Guardrails         |
|  Stage 3: Stateful Session Taint Firewall (blocks exfil chains)   |
|  Stage 4: Scoped Single-Use HMAC-SHA256 HITL Approval Gate        |
|  Stage 5: Hash-Chained Compliance Receipt (`receipts.py`)         |
+-------------------------------------------------------------------+
        | (strict JSON-RPC 2.0 response; Asa metadata in result._meta)
        v
  Upstream MCP Tool Servers (CRM DB, Email, Web, Cloud, Shell)
```

## Shadow Mode vs. Enforce Mode
Enterprise security teams rarely flip a blocking gateway on Day 1 without measuring false positives.
- **`--mode shadow`**: Evaluates every rule and logs `SHADOW_DENY` / `SHADOW_REQUIRE_HITL` receipts to the hash-chained ledger and `/asa/metrics` without interrupting live workflows.
- **`--mode enforce`** (default): Hard-blocks policy violations with structured JSON-RPC errors and receipts.
