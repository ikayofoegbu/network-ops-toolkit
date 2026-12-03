"""Command-line interface for bounded diagnostics."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Sequence

from . import qra
from .diagnostics import demo_report, probe
from .qra_openssl import DEFAULT_GROUP, HYBRID_GROUPS


def format_text(report: dict[str, Any]) -> str:
    target = report["target"]
    lines = [
        "NETWORK OPS TOOLKIT — CONNECTIVITY REPORT",
        "[SYNTHETIC DEMO — NO NETWORK TRAFFIC]" if report.get("synthetic_demo") else "[LIVE LOCAL SOCKET OBSERVATIONS]",
        f"Target: {target['host']}:{target['port']}",
        f"DNS: {report['dns']['status']}",
    ]
    for address in report["dns"]["addresses"]:
        lines.append(f"  Resolved: {address['address']} ({address['family']})")
    lines.append(f"TCP: {report['tcp']['status']}")
    if "tls" in report:
        lines.append(f"TLS: {report['tls']['status']} (certificate and hostname verification required)")
    for attempt in report["tcp"]["attempts"]:
        lines.append(
            f"  {attempt['address']} ({attempt['family']}): {attempt['outcome']} "
            f"in {attempt['elapsed_ms']:.2f} ms"
        )
        if "tls" in attempt:
            observed = attempt["tls"]
            detail = observed.get("verify_message") or observed.get("reason") or observed.get("protocol")
            lines.append(f"    TLS: {observed['status']}" + (f" ({detail})" if detail else ""))
    if report["tcp"]["skipped_addresses"]:
        lines.append(f"  Not attempted: {report['tcp']['skipped_addresses']} additional addresses")
    lines.append(f"Assessment: {report['assessment']['classification']}")
    lines.append(report["assessment"]["interpretation"])
    lines.append("Suggested next checks:")
    lines.extend(f"  - {check}" for check in report["assessment"]["next_checks"])
    return "\n".join(lines)


def positive_port(text: str) -> int:
    try:
        port = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def bounded_timeout(text: str) -> float:
    try:
        timeout = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be a number") from exc
    if not 0.1 <= timeout <= 10.0:
        raise argparse.ArgumentTypeError("timeout must be from 0.1 to 10 seconds")
    return timeout


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a bounded, single-port TCP connectivity check.")
    subs = parser.add_subparsers(dest="command", required=True)
    command = subs.add_parser("probe", help="Perform local DNS and TCP diagnostics for one host and port")
    command.add_argument("--host", required=True, help="Hostname or IP address, not a URL")
    command.add_argument("--port", type=positive_port, required=True, help="TCP port 1–65535")
    command.add_argument("--timeout", type=bounded_timeout, default=2.0, help="Timeout for each address's TCP connect and optional TLS handshake (0.1–10 seconds per phase)")
    command.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    command.add_argument("--tls", action="store_true", help="Validate a direct TLS handshake and certificate on the same TCP connection")
    demo = subs.add_parser("demo", help="Print deterministic synthetic output without network activity")
    demo.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    assessment = subs.add_parser("qra", help="Assess one authorized TLS target or read a local inventory")
    assessment.add_argument("--host", help="Explicitly authorized hostname or IP address")
    assessment.add_argument("--port", type=positive_port, help="TCP port of the authorized TLS service")
    assessment.add_argument("--timeout", type=bounded_timeout, default=2.0)
    assessment.add_argument("--inventory", type=Path, help="Read a local JSON inventory without dialing its entries")
    assessment.add_argument("--openssl", action="store_true", help="Use system OpenSSL for certificate algorithm details")
    assessment.add_argument("--hybrid", nargs="?", const=DEFAULT_GROUP, choices=HYBRID_GROUPS,
                            help="Try an OpenSSL TLS 1.3 comparison offer using this hybrid group")
    assessment.add_argument("--hybrid-only", action="store_true", help="Also try an offer restricted to the hybrid group")
    assessment.add_argument("--ca-file", type=Path, help="Use an explicit PEM trust bundle for this invocation")
    assessment.add_argument("--json", action="store_true", help="Machine-readable JSON output")

    args = parser.parse_args(argv)
    if args.command == "qra":
        if (args.host is None) != (args.port is None) or (args.host is None and args.inventory is None):
            assessment.error("provide both --host and --port, or use --inventory for offline inspection")
        if args.hybrid_only and not args.hybrid:
            assessment.error("--hybrid-only requires --hybrid")
        if args.host is None and (args.openssl or args.hybrid or args.ca_file):
            assessment.error("TLS backend options require --host and --port")
        try:
            inventory = qra.load_inventory(args.inventory) if args.inventory else []
            if args.host is None:
                report = qra.new_report(inventory)
            else:
                report = qra.assess(
                    args.host, args.port, args.timeout, inventory, use_openssl=args.openssl,
                    hybrid_group=args.hybrid, hybrid_only=args.hybrid_only,
                    ca_file=args.ca_file.resolve() if args.ca_file else None,
                )
        except ValueError as exc:
            assessment.error(str(exc))
        except OSError:
            parser.exit(1, "netops qra: unable to read the inventory or initialize TLS trust\n")
        print(json.dumps(report, indent=2) if args.json else qra.format_text(report))
        return 0
    if args.command == "demo":
        report = demo_report()
    else:
        try:
            report = probe(args.host, args.port, args.timeout, tls=True) if args.tls else probe(args.host, args.port, args.timeout)
        except ValueError as exc:
            parser.error(str(exc))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_text(report))
    return 0 if report["assessment"]["classification"] in {"tcp_connected", "tls_validated"} else 1

