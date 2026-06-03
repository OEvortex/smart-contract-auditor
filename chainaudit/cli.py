"""CLI: chainaudit scan <target>"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import scanner
from .report import write_html, write_json


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="chainaudit",
        description="Slither + Slither-trained classifier for smart contracts.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    scan_p = sub.add_parser("scan", help="scan a .sol/.rs file or directory")
    scan_p.add_argument("target", type=Path, help="path to scan")
    scan_p.add_argument("--json", action="store_true", help="emit JSON to stdout")
    scan_p.add_argument("--report-dir", type=Path, default=None,
                        help="if set, write report.json and report.html here")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd != "scan":
        return 2

    result = scanner.scan(args.target)
    result["target"] = str(args.target)

    if args.report_dir:
        rd = args.report_dir
        write_json(result, rd / "report.json")
        write_html(result, rd / "report.html")

    if args.json:
        json.dump(result, sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
    else:
        _print_human(result)

    return 0 if result.get("ok", True) else 1


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _print_human(result: dict) -> None:
    print(f"target:      {result.get('target')}")
    print(f"chain:       {result.get('chain')}")
    print(f"risk_score:  {result.get('risk_score')} / 100")
    if not result.get("ok", True):
        print(f"error:       {result.get('error')}")
        return
    findings = result.get("findings", [])
    if not findings:
        print("findings:    none")
        return
    print(f"findings:    {len(findings)}")
    for f in sorted(findings, key=lambda x: _SEVERITY_ORDER.get(x.get("severity"), 9)):
        sev = f.get("severity", "?")
        print(f"  [{sev:8s}] {f.get('title')}  ({f.get('rule_id') or f.get('check')})  count={f.get('count', 1)}")


if __name__ == "__main__":
    sys.exit(main())
