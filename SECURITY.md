# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability
Asa is security-critical infrastructure designed to enforce deterministic trust boundaries around autonomous AI agents. If you discover a policy bypass, cryptographic verification flaw, header-spoofing edge case, or proxy vulnerability:

1. **Do not** open a public GitHub issue with an active exploit.
2. Use GitHub **Private Vulnerability Reporting** (Security tab -> *Report a vulnerability*) or email the maintainers directly with:
   - Affected file/component and Asa version
   - Minimal reproduction payload (JSON-RPC / HTTP request / manifest)
   - Expected vs. actual gateway decision
3. We aim to acknowledge reports within **48 hours** and issue a patched release with regression tests in `tests/test_asa.py`.
