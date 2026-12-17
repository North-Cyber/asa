# Contributing to Asa

We welcome pull requests covering new MCP/A2A security controls, policy primitives, SIEM/OpenTelemetry exporters, bypass reports, and regression tests.

## Design Principles
1. **Zero Mandatory Core Dependencies:** Keep core enforcement in Python's standard library so security teams can audit every line and run Asa anywhere without dependency supply-chain risk.
2. **Deterministic Controls Only:** Never rely on an LLM to police another LLM inside the enforcement path.
3. **Honest Threat Modeling:** Every new control must document both what it stops and its known bypasses/non-goals in `docs/THREAT_MODEL.md`.
4. **Every Control Needs a Test:** Include passing and failing regression tests in `tests/test_asa.py`.

## Local Verification Before Opening a PR
```bash
py -W error::ResourceWarning -m unittest discover -s tests -v
py asa_cli.py demo
py asa_cli.py live-test
py examples/ollama_agent_demo.py --simulate
```
