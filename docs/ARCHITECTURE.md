# Asa Architecture Guide (Plain English)

## How a Tool Call Flows Through Asa

```text
  AI Agent (Claude / GPT / Gemini / Cursor / Local LLM)
        |
        |  MCP 2026-07-28 (Streamable HTTP POST or stdio JSON-RPC)
        v
+-------------------------------------------------------------------+
|               ASA TRANSPORT PROXY (HTTP / stdio)                  |
|  - HTTP Origin Validation -> 403 Forbidden (DNS rebinding guard)  |
|  - HTTP Mcp-Method & Mcp-Name == JSON-RPC body check -> 400       |
|  - Rejects legacy GET/DELETE on /mcp -> 405 Method Not Allowed    |
|  - Live `tools/list` integrity & stealth-Unicode inspection       |
+-------------------------------------------------------------------+
        |
        v
+-------------------------------------------------------------------+
|             ASA 5-STAGE RUNTIME GATEWAY (gateway.py)              |
|  Stage 1: Cryptographic Pinning (`asa.lock.json` SHA-256 check)   |
|  Stage 2: Argument Guardrails (SSH keys, .env, DROP TABLE)        |
|  Stage 3: Stateful Session Taint Firewall (blocks exfil chains)   |
|  Stage 4: Scoped Single-Use HMAC-SHA256 HITL Approval Gate        |
|  Stage 5: Hash-Chained Compliance Receipt (`receipts.py`)         |
+-------------------------------------------------------------------+
        | (forwarded ONLY on ALLOW or shadow-mode audit)
        v
  Upstream MCP Tool Servers (CRM DB, Email, Web, Cloud, Shell)
```

## Shadow Mode vs. Enforce Mode
Real enterprise security teams never turn on a hard-blocking proxy on Day 1 without measuring false positives.
- **`--mode shadow`**: Evaluates every rule and logs `SHADOW_DENY` / `SHADOW_REQUIRE_HITL` receipts to the hash-chained ledger and `/asa/metrics` without interrupting live workflows.
- **`--mode enforce`** (default): Hard-blocks violations with structured JSON-RPC errors and receipts.
