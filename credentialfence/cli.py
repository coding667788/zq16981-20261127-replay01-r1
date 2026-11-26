from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .audit import audit_case
from .model import InputError, load_case
from .plan import plan_case
from .reference import reference_audit


def _read_input(path: str | None) -> dict:
    if path:
        p = Path(path)
        with p.open("r", encoding="utf-8-sig") as f:
            return json.load(f)
    return json.load(sys.stdin)


def _print_json(value: object, output: str | None = None) -> int:
    text = json.dumps(value, indent=2, ensure_ascii=False, sort_keys=False, default=str)
    if output:
        Path(output).write_text(text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="credentialfence", description="Audit/replan one-time credentials across offline nodes")
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="audit one input log")
    a.add_argument("input", nargs="?", help="JSON input path; omit to read stdin")
    a.add_argument("--apply", default="", help="comma-separated barrier IDs to apply")
    a.add_argument("--mode", choices=["full", "complete", "reference"], default="full")
    a.add_argument("--reference-max-events", type=int, default=8)
    a.add_argument("--output", "-o", help="write JSON report here")
    a.add_argument("--check", action="store_true", help="exit 1 when category is not safe")

    p = sub.add_parser("plan", help="choose minimum-cost barriers")
    p.add_argument("input", nargs="?", help="JSON input path; omit to read stdin")
    p.add_argument("--output", "-o")
    p.add_argument("--check", action="store_true", help="exit 1 when no plan is found")

    r = sub.add_parser("reference", help="independent permutation oracle for small logs")
    r.add_argument("input")
    r.add_argument("--apply", default="")
    r.add_argument("--max-events", type=int, default=8)
    r.add_argument("--output", "-o")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        data = _read_input(getattr(args, "input", None))
        case = load_case(data)
        if args.command == "audit":
            ids = [x.strip() for x in args.apply.split(",") if x.strip()]
            if args.mode == "reference":
                report = reference_audit(case, ids, max_events=args.reference_max_events)
            else:
                report = audit_case(case, ids, mode="full")
            code = _print_json(report, args.output)
            if args.check and report.get("category") != "safe":
                return 1
            return code

        if args.command == "plan":
            report = plan_case(case)
            code = _print_json(report, args.output)
            if args.check and report.get("category") != "plan_found":
                return 1
            return code

        if args.command == "reference":
            ids = [x.strip() for x in args.apply.split(",") if x.strip()]
            report = reference_audit(case, ids, max_events=args.max_events)
            return _print_json(report, args.output)
    except (FileNotFoundError, json.JSONDecodeError, InputError, ValueError) as exc:
        _print_json({"ok": False, "category": "invalid_cli_input", "error": str(exc)})
        return 2

    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
