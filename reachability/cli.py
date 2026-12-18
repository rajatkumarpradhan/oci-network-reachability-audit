"""Command line entry point: ``python -m reachability.cli samples/vcn.json``."""

from __future__ import annotations

import argparse
import json
import sys

from .model import ExportError, SENSITIVE_PORTS, load_vcn
from .rules import audit, sensitive_exposure

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reachability-audit",
        description="Audit an OCI VCN export for internet-reachable exposure.",
    )
    parser.add_argument("export", help="VCN export JSON")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "--private-subnet",
        action="append",
        default=[],
        metavar="NAME",
        help="subnet that must not allow public IPs (repeatable)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        vcn = load_vcn(args.export)
    except ExportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    report = audit(vcn, tuple(args.private_subnet))
    counts = report.severity_counts()
    exposure = sensitive_exposure(vcn)

    if args.format == "json":
        print(
            json.dumps(
                {
                    "vcn": vcn.display_name,
                    "subnets": len(vcn.subnets),
                    "security_lists": len(vcn.security_lists),
                    "network_security_groups": len(vcn.nsgs),
                    "findings": [
                        {"code": finding.code, "severity": finding.severity, "subject": finding.subject, "detail": finding.detail}
                        for finding in report.findings
                    ],
                    "severity": counts,
                    "sensitive_exposure": {str(port): subnets for port, subnets in exposure.items()},
                    "blocking": report.blocking,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(f"vcn                 {vcn.display_name}")
        print(f"subnets             {len(vcn.subnets)}")
        print(f"security lists      {len(vcn.security_lists)}")
        print(f"nsgs                {len(vcn.nsgs)}")
        print(
            f"findings            {len(report.findings)} "
            f"(critical {counts['critical']}, high {counts['high']}, medium {counts['medium']}, low {counts['low']})"
        )
        print("")
        for finding in report.findings:
            print(f"[{finding.severity:>8}] {finding.code:<32} {finding.subject:<22} {finding.detail}")
        if exposure:
            print("")
            print("internet-reachable sensitive ports")
            for port, subnets in exposure.items():
                print(f"  {port:>5} {SENSITIVE_PORTS[port]:<14} {', '.join(subnets)}")

    return EXIT_FINDINGS if report.blocking else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
