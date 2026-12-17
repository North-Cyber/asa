#!/usr/bin/env python3
"""
Asa CLI v0.3: Agentic Policy Engine, Pre-Flight Scanner, Lockfile Manager,
Fail-Closed MCP 2026-07-28 Proxies (HTTP + stdio), SARIF & SIEM CEF Exporters.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict

from asa.gateway import AsaGateway
from asa.lockfile import build_lockfile, load_json, save_lockfile, verify_manifest
from asa.policy import AsaPolicy
from asa.proxy_http import create_http_proxy_server
from asa.proxy_stdio import AsaStdioProxy
from asa.receipts import AuditLedger, export_ledger_cef, verify_ledger
from asa.scanner import export_sarif, scan_manifest
from demo_attack import run_demo
from live_proxy_demo import run_live_proxy_demo


def _load_lockfile_fail_closed(
    lock_path: Path,
    manifest: Dict[str, Any],
    policy: AsaPolicy,
    allow_bootstrap: bool,
) -> Dict[str, Any]:
    """Fail-closed lockfile loader: refuses to silently invent trust if asa.lock.json is missing."""
    if lock_path.exists():
        return load_json(lock_path)
    if not policy.require_lockfile or allow_bootstrap:
        print(
            f"[ASA WARNING] Lockfile '{lock_path}' not found; bootstrapping from manifest due to explicit override.",
            file=sys.stderr,
        )
        return build_lockfile(manifest)
    raise FileNotFoundError(
        f"Fail-closed security error: required lockfile '{lock_path}' does not exist. "
        f"Run 'asa lock <manifest> --out {lock_path}' first, or pass --allow-unpinned-bootstrap for local dev."
    )


def cmd_scan(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    manifest = load_json(manifest_path)

    policy_caps = None
    if args.policy and Path(args.policy).exists():
        policy = AsaPolicy.from_file(Path(args.policy))
        policy_caps = policy.tool_capabilities

    report = scan_manifest(manifest, policy_caps)
    print(f"\n=== Asa Pre-Flight Scan | {manifest_path.name} ===")
    print(f"Tools Analyzed      : {report['tool_count']}")
    print(f"Capabilities Found  : {', '.join(report['capabilities_present']) or 'None'}")
    print(f"Lethal Trifecta     : {'YES (HIGH RISK)' if report['lethal_trifecta'] else 'No'}")
    print(f"Blast Radius Score  : {report['blast_radius_score']}/100\n")

    if args.sarif_out:
        sarif_path = Path(args.sarif_out)
        export_sarif(report, manifest_path.name, sarif_path)
        print(f"[INFO] Exported SARIF 2.1.0 report to: {sarif_path.resolve()}\n")

    if not report["alerts"]:
        print("[PASS] No stealth Unicode, poisoning patterns, or high-risk chains detected.")
        return 0

    print(f"Findings ({len(report['alerts'])}):")
    for alert in report["alerts"]:
        print(f"  [{alert['severity']}] {alert['code']} ({alert['tool']} | {alert.get('owasp', 'OWASP')})")
        print(f"      -> {alert['message']}")

    has_critical = any(a["severity"] == "CRITICAL" for a in report["alerts"])
    return 1 if has_critical else 0


def cmd_lock(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    out_path = Path(args.out)
    manifest = load_json(manifest_path)
    lockfile = build_lockfile(manifest, source_name=manifest_path.name)
    save_lockfile(lockfile, out_path)
    print(f"[PASS] Pinned {lockfile['tool_count']} tools to {out_path}")
    for name, info in lockfile["tools"].items():
        print(f"  - {name:<20} {info['sha256'][:26]}...")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    manifest = load_json(Path(args.manifest))
    lockfile = load_json(Path(args.lock))
    res = verify_manifest(manifest, lockfile)

    print(f"\n=== Asa Lockfile Verification ({res['checked_tools']} tools checked) ===")
    if res["verified"]:
        print("[PASS] All live tools match pinned cryptographic hashes.")
        return 0

    print(f"[FAIL] Detected {res['finding_count']} integrity violation(s):")
    for f in res["findings"]:
        print(f"  [{f['status']}] {f['tool']} ({f.get('owasp', 'OWASP')}): {f['detail']}")
    return 1


def cmd_audit_verify(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger)
    res = verify_ledger(ledger_path)
    if res["valid"]:
        print(f"[PASS] Audit ledger intact: {res['entries']} hash-chained receipts verified.")
        print(f"       Head hash: {res['head_hash']}")
        return 0
    print(f"[FAIL] Audit ledger verification failed: {res['error']}")
    return 1


def cmd_audit_export(args: argparse.Namespace) -> int:
    count = export_ledger_cef(Path(args.ledger), Path(args.out))
    print(f"[PASS] Exported {count} SIEM CEF events to {Path(args.out).resolve()}")
    return 0


def cmd_proxy_http(args: argparse.Namespace) -> int:
    policy = AsaPolicy.from_file(Path(args.policy))
    manifest = load_json(Path(args.manifest))
    try:
        lockfile = _load_lockfile_fail_closed(
            Path(args.lock), manifest, policy, args.allow_unpinned_bootstrap
        )
    except FileNotFoundError as exc:
        print(f"[ASA ERROR] {exc}", file=sys.stderr)
        return 2

    ledger = AuditLedger(Path(args.ledger))
    gw = AsaGateway(
        policy=policy,
        live_manifest=manifest,
        lockfile=lockfile,
        ledger=ledger,
        enforcement_mode=args.mode,
    )
    server = create_http_proxy_server(
        host=args.host,
        port=args.port,
        upstream_url=args.upstream,
        gateway=gw,
    )
    print(f"[ASA] Streamable HTTP Proxy listening on http://{args.host}:{args.port}/mcp", file=sys.stderr)
    print(
        f"[ASA] Forwarding to {args.upstream} | mode={gw.enforcement_mode} | "
        f"session_binding={policy.http_session_binding} | ledger={args.ledger}",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[ASA] Shutting down HTTP proxy cleanly.", file=sys.stderr)
    finally:
        server.server_close()
    return 0


def cmd_proxy_stdio(args: argparse.Namespace) -> int:
    cmd = args.upstream_cmd
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print(
            "Error: specify upstream MCP command after '--' "
            "(e.g., py asa_cli.py proxy-stdio -- py -m asa.mock_mcp_server --mode stdio)",
            file=sys.stderr,
        )
        return 2

    policy = AsaPolicy.from_file(Path(args.policy))
    manifest = load_json(Path(args.manifest))
    try:
        lockfile = _load_lockfile_fail_closed(
            Path(args.lock), manifest, policy, args.allow_unpinned_bootstrap
        )
    except FileNotFoundError as exc:
        print(f"[ASA ERROR] {exc}", file=sys.stderr)
        return 2

    ledger = AuditLedger(Path(args.ledger))
    gw = AsaGateway(
        policy=policy,
        live_manifest=manifest,
        lockfile=lockfile,
        ledger=ledger,
        enforcement_mode=args.mode,
    )
    proxy = AsaStdioProxy(gateway=gw, upstream_cmd=cmd)
    return proxy.run()


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="asa",
        description="Asa v0.3: Open-Source Agentic Policy Engine & MCP 2026-07-28 Runtime Gateway",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run the 6-step in-process attack & defense simulation.")
    p_demo.set_defaults(func=lambda _a: run_demo())

    p_live = sub.add_parser("live-test", help="Run live end-to-end HTTP + stdio network proxy verification.")
    p_live.set_defaults(func=lambda _a: run_live_proxy_demo())

    p_scan = sub.add_parser("scan", help="Scan an MCP manifest for poisoning, stealth Unicode & blast radius.")
    p_scan.add_argument("manifest", help="Path to MCP tool manifest JSON")
    p_scan.add_argument("--policy", default="asa_policy.json", help="Optional Asa policy JSON")
    p_scan.add_argument("--sarif-out", help="Optional path to export SARIF 2.1.0 for GitHub Security tab")
    p_scan.set_defaults(func=cmd_scan)

    p_lock = sub.add_parser("lock", help="Generate cryptographic SHA-256 lockfile for approved tools.")
    p_lock.add_argument("manifest", help="Path to approved tool manifest JSON")
    p_lock.add_argument("--out", default="asa.lock.json", help="Output lockfile path")
    p_lock.set_defaults(func=cmd_lock)

    p_verify = sub.add_parser("verify", help="Verify live tool manifest against asa.lock.json.")
    p_verify.add_argument("manifest", help="Path to live tool manifest JSON")
    p_verify.add_argument("--lock", default="asa.lock.json", help="Path to pinned lockfile")
    p_verify.set_defaults(func=cmd_verify)

    p_audit = sub.add_parser("audit-verify", help="Verify tamper-evident hash chain of an audit ledger.")
    p_audit.add_argument("ledger", help="Path to JSONL audit ledger file")
    p_audit.set_defaults(func=cmd_audit_verify)

    p_export = sub.add_parser("audit-export", help="Export JSONL audit receipts to SIEM CEF format.")
    p_export.add_argument("ledger", help="Path to JSONL audit ledger file")
    p_export.add_argument("--out", default="asa_siem.cef", help="Output CEF file path")
    p_export.set_defaults(func=cmd_audit_export)

    p_http = sub.add_parser("proxy-http", help="Run live MCP 2026-07-28 Streamable HTTP security proxy.")
    p_http.add_argument("--host", default="127.0.0.1")
    p_http.add_argument("--port", type=int, default=8787)
    p_http.add_argument("--upstream", required=True, help="Upstream MCP HTTP endpoint URL")
    p_http.add_argument("--policy", default="asa_policy.json")
    p_http.add_argument("--manifest", default="mcp_tools_clean.json")
    p_http.add_argument("--lock", default="asa.lock.json")
    p_http.add_argument("--ledger", default="asa_http_audit.jsonl")
    p_http.add_argument("--mode", choices=["enforce", "shadow"], default="enforce")
    p_http.add_argument(
        "--allow-unpinned-bootstrap",
        action="store_true",
        help="Explicitly allow local dev startup without a pre-generated asa.lock.json",
    )
    p_http.set_defaults(func=cmd_proxy_http)

    p_stdio = sub.add_parser("proxy-stdio", help="Wrap a local MCP stdio server with Asa security proxy.")
    p_stdio.add_argument("--policy", default="asa_policy.json")
    p_stdio.add_argument("--manifest", default="mcp_tools_clean.json")
    p_stdio.add_argument("--lock", default="asa.lock.json")
    p_stdio.add_argument("--ledger", default="asa_stdio_audit.jsonl")
    p_stdio.add_argument("--mode", choices=["enforce", "shadow"], default="enforce")
    p_stdio.add_argument(
        "--allow-unpinned-bootstrap",
        action="store_true",
        help="Explicitly allow local dev startup without a pre-generated asa.lock.json",
    )
    p_stdio.add_argument("upstream_cmd", nargs=argparse.REMAINDER, help="Upstream MCP command after '--'")
    p_stdio.set_defaults(func=cmd_proxy_stdio)

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
