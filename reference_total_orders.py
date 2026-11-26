#!/usr/bin/env python3
"""Standalone wrapper for the independent all-permutations reference oracle.

Example:
  python reference_total_orders.py cases/double_spend_lag.json
  python reference_total_orders.py cases/repairable_transfer_barrier.json \
      --apply b-global-durable-claim-before-receipt
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from credentialfence.model import load_case_file
from credentialfence.reference import enumerate_legal_total_orders, reference_audit


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input")
    p.add_argument("--apply", default="", help="comma-separated barrier IDs")
    p.add_argument("--max-events", type=int, default=8)
    p.add_argument("--audit", action="store_true", help="emit full reference audit JSON")
    args = p.parse_args()

    case = load_case_file(args.input)
    ids = [x.strip() for x in args.apply.split(",") if x.strip()]
    if args.audit:
        print(json.dumps(reference_audit(case, ids, args.max_events), indent=2, ensure_ascii=False, default=str))
        return 0

    orders = enumerate_legal_total_orders(case, ids, max_events=args.max_events)
    print(json.dumps({"count": len(orders), "orders": [o["order"] for o in orders]}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
