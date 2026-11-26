from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from credentialfence.audit import audit_case
from credentialfence.model import load_case
from credentialfence.plan import plan_case
from credentialfence.reference import enumerate_legal_total_orders, reference_audit

CASES = ROOT / "cases"


def load_name(name: str):
    return load_case(json.loads((CASES / name).read_text(encoding="utf-8")))


class AuditExamplesTests(unittest.TestCase):
    def test_safe_single(self):
        report = audit_case(load_name("safe_single.json"))
        self.assertEqual(report["category"], "safe")
        self.assertEqual(report["stats"]["complete_replay_count"], 1)
        req = report["requests"][0]
        self.assertEqual(req["possible_outcomes"], ["success"])
        self.assertTrue(req["has_success_outcome"])

    def test_double_spend_witness_and_tie_prefix(self):
        case = load_name("double_spend_lag.json")
        report = audit_case(case)
        self.assertEqual(report["category"], "illegal_outcomes_possible")
        self.assertEqual(report["stats"]["complete_replay_count"], 20)
        self.assertEqual(
            report["shortest_problem_prefix"],
            ["a-verify", "a-receipt", "b-verify", "b-receipt"],
        )
        witness = report["shortest_problem_witness"]
        self.assertTrue(witness["extendable_to_complete_legal_log"])
        self.assertEqual(len(witness["complete_order"]), 6)
        v = report["violations"][0]
        self.assertEqual(v["code"], "double_valid_receipt")
        self.assertEqual(set(v["receipt_ids"]), {"rcpt-a", "rcpt-b"})

    def test_invalid_signature_is_still_illegal_success(self):
        report = audit_case(load_name("invalid_signature_still_illegal.json"))
        self.assertEqual(report["category"], "illegal_outcomes_possible")
        codes = {v["code"] for v in report["violations"]}
        self.assertIn("invalid_signature_success", codes)

    def test_broadening_transfer_success_is_flagged(self):
        case = load_name("invalid_transfer_success.json")
        report = audit_case(case)
        self.assertEqual(report["category"], "illegal_outcomes_possible")
        self.assertTrue(any(v["code"] == "invalid_transfer_success" for v in report["violations"]))
        plan = plan_case(case)
        self.assertEqual(plan["category"], "still_illegal_outcomes")

    def test_impossible_cycle(self):
        case = load_name("impossible_cycle.json")
        report = audit_case(case)
        self.assertEqual(report["category"], "impossible_input")
        self.assertTrue(report["cycle"])

    def test_crash_erases_volatile_transfer(self):
        case = load_case(
            {
                "case_id": "crash-transfer-denied",
                "sources": ["A"],
                "credentials": [
                    {"id": "c1", "scope": ["r1"], "holder": "alice", "signature_valid": True}
                ],
                "requests": [{"id": "req-crash", "required": True}],
                "events": [
                    {"id": "claim", "source": "A", "type": "transfer_claim", "transfer": "t", "credential": "c1", "to_holder": "bob", "scope": ["r1"]},
                    {"id": "crash", "source": "A", "type": "crash"},
                    {"id": "verify", "source": "A", "type": "verify", "request": "req-crash", "credential": "c1", "holder": "bob", "region": "r1", "transfer": "t"},
                    {"id": "denied-receipt", "source": "A", "type": "persist_receipt", "request": "req-crash", "receipt": "rd", "credential": "c1", "transfer": "t"},
                    {"id": "publish", "source": "A", "type": "publish", "request": "req-crash"},
                ],
            }
        )
        report = audit_case(case)
        self.assertEqual(report["category"], "safe")
        outcomes = report["requests"][0]["possible_outcomes"]
        self.assertIn("denied_invalid_transfer", outcomes)
        self.assertNotIn("success", outcomes)

    def test_any_verdict_publication_requires_durable_receipt_record(self):
        case = load_case(
            {
                "sources": ["A"],
                "credentials": [{"id": "c1", "scope": ["r1"], "holder": "alice", "signature_valid": True}],
                "requests": ["q"],
                "events": [
                    {"id": "verify", "source": "A", "type": "verify", "request": "q", "credential": "c1", "holder": "alice", "region": "outside"},
                    {"id": "publish", "source": "A", "type": "publish", "request": "q"},
                ],
            }
        )
        report = audit_case(case)
        self.assertEqual(report["category"], "illegal_outcomes_possible")
        self.assertTrue(any(v["code"] == "publication_before_durable_receipt" for v in report["violations"]))

    def test_duplicate_receipt_id_is_idempotent_not_double_spend(self):
        case = load_case(
            {
                "case_id": "duplicate-receipt-id",
                "sources": ["A"],
                "credentials": [{"id": "c1", "scope": ["r1"], "holder": "alice", "signature_valid": True}],
                "requests": ["req-dup"],
                "events": [
                    {"id": "verify", "source": "A", "type": "verify", "request": "req-dup", "credential": "c1", "holder": "alice", "region": "r1"},
                    {"id": "r1", "source": "A", "type": "persist_receipt", "request": "req-dup", "receipt": "same", "credential": "c1"},
                    {"id": "r2", "source": "A", "type": "persist_receipt", "request": "req-dup", "receipt": "same", "credential": "c1"},
                ],
            }
        )
        report = audit_case(case)
        self.assertEqual(report["category"], "safe")
        self.assertEqual(report["violations"], [])
        self.assertIn("success", report["requests"][0]["possible_outcomes"])

    def test_atomic_split_child_uses_root_consumption_right(self):
        case = load_case(
            {
                "case_id": "split-child",
                "sources": ["A"],
                "credentials": [
                    {"id": "root", "scope": ["north", "south"], "holder": "site", "signature_valid": True},
                    {"id": "child-n", "root": "root", "scope": ["north"], "holder": "site", "signature_valid": True},
                ],
                "requests": ["req-split"],
                "events": [
                    {"id": "split", "source": "A", "type": "split", "root": "root", "children": ["child-n"]},
                    {"id": "verify", "source": "A", "type": "verify", "request": "req-split", "credential": "child-n", "holder": "site", "region": "north"},
                    {"id": "receipt", "source": "A", "type": "persist_receipt", "request": "req-split", "receipt": "r", "credential": "child-n"},
                    {"id": "publish", "source": "A", "type": "publish", "request": "req-split"},
                ],
            }
        )
        report = audit_case(case)
        self.assertEqual(report["category"], "safe", report["violations"])
        receipt_right = report["requests"][0]
        self.assertIn("success", receipt_right["possible_outcomes"])

    def test_receipt_replica_lost_in_crash_allows_double_spend_witness(self):
        case = load_case(
            {
                "case_id": "receipt-arrival-crash",
                "sources": ["A", "B"],
                "credentials": [{"id": "root", "right_id": "right:root", "scope": ["d"], "holder": "h", "signature_valid": True}],
                "requests": ["req-a", "req-b"],
                "events": [
                    {"id": "a-verify", "source": "A", "type": "verify", "request": "req-a", "credential": "root", "holder": "h", "region": "d"},
                    {"id": "a-receipt", "source": "A", "type": "persist_receipt", "request": "req-a", "receipt": "ra", "credential": "root"},
                    {"id": "a-send", "source": "A", "type": "send", "message": "receipt-msg", "payload_kind": "receipt", "receipt": "ra", "request": "req-a", "credential": "root"},
                    {"id": "b-verify", "source": "B", "type": "verify", "request": "req-b", "credential": "root", "holder": "h", "region": "d"},
                    # Volatile replica arrival is lost by the crash before B persists.
                    {"id": "b-recv", "source": "B", "type": "receive", "message": "receipt-msg", "payload_kind": "receipt", "persist": False},
                    {"id": "b-crash", "source": "B", "type": "crash"},
                    {"id": "b-receipt", "source": "B", "type": "persist_receipt", "request": "req-b", "receipt": "rb", "credential": "root"},
                ],
            }
        )
        report = audit_case(case)
        self.assertEqual(report["category"], "illegal_outcomes_possible")
        double = next(v for v in report["violations"] if v["code"] == "double_valid_receipt")
        self.assertEqual(set(double["receipt_ids"]), {"ra", "rb"})
        self.assertTrue(double["witness"]["extendable_to_complete_legal_log"])

    def test_persistent_receipt_replica_blocks_second_receipt(self):
        case = load_case(
            {
                "case_id": "durable-receipt-replica",
                "sources": ["A", "B"],
                "credentials": [{"id": "root", "right_id": "right:root", "scope": ["d"], "holder": "h", "signature_valid": True}],
                "requests": ["req-a", "req-b"],
                "events": [
                    {"id": "a-receipt", "source": "A", "type": "persist_receipt", "request": "req-a", "receipt": "ra", "credential": "root"},
                    {"id": "a-send", "source": "A", "type": "send", "message": "m", "payload_kind": "receipt", "receipt": "ra", "request": "req-a", "credential": "root"},
                    {"id": "b-verify", "source": "B", "type": "verify", "request": "req-b", "credential": "root", "holder": "h", "region": "d"},
                    {"id": "b-recv", "source": "B", "type": "receive", "message": "m", "payload_kind": "receipt", "persist": True},
                    {"id": "b-receipt", "source": "B", "type": "persist_receipt", "request": "req-b", "receipt": "rb", "credential": "root"},
                ],
            }
        )
        report = audit_case(case)
        self.assertEqual(report["category"], "safe", report["violations"])
        req_b = next(r for r in report["requests"] if r["request"] == "req-b")
        self.assertIn("denied_already_consumed", req_b["possible_outcomes"])

    def test_claim_and_ack_persistence_are_separate_steps(self):
        base = {
            "policy": {"require_durable_ack": True},
            "sources": ["A", "B"],
            "credentials": [{"id": "c", "scope": ["r"], "holder": "a", "signature_valid": True}],
            "requests": ["q"],
            "events": [
                {"id": "claim", "source": "A", "type": "transfer_claim", "transfer": "t", "credential": "c", "to_holder": "b", "scope": ["r"], "ack_required": True, "durable": True},
                {"id": "sendack", "source": "B", "type": "send", "message": "ack", "payload_kind": "ack", "transfer": "t"},
                {"id": "ack", "source": "A", "type": "receive", "message": "ack", "payload_kind": "ack", "transfer": "t"},
                {"id": "verify", "source": "A", "type": "verify", "request": "q", "credential": "c", "holder": "b", "region": "r", "transfer": "t"},
                {"id": "receipt", "source": "A", "type": "persist_receipt", "request": "q", "receipt": "r1", "credential": "c", "transfer": "t"},
            ],
        }
        unsafe = audit_case(load_case(base))
        self.assertEqual(unsafe["category"], "illegal_outcomes_possible")
        self.assertTrue(any(v["code"] == "invalid_transfer_success" for v in unsafe["violations"]))

        safe_dict = json.loads(json.dumps(base))
        safe_dict["events"].insert(3, {"id": "flush-ack", "source": "A", "type": "persist_ack", "transfer": "t"})
        safe = audit_case(load_case(safe_dict))
        self.assertEqual(safe["category"], "safe", safe["violations"])


class PlanTests(unittest.TestCase):
    def test_transfer_plan_selects_cheapest_effective_barrier(self):
        case = load_name("repairable_transfer_barrier.json")
        plan = plan_case(case)
        self.assertEqual(plan["category"], "plan_found")
        self.assertEqual(plan["selected_barriers"], ["b-global-durable-claim-before-receipt"])
        self.assertEqual(plan["cost"], 2)
        self.assertEqual(plan["audit"]["category"], "safe")
        self.assertTrue(plan["audit"]["requests"][0]["has_success_outcome"])
        stats = plan["audit"]["stats"]
        self.assertLess(stats["persistent_state_buckets"], stats["dag_nodes"])
        self.assertGreater(stats["persistent_equivalent_prefix_hits"], stats["exact_equivalent_prefix_merges"])

    def test_double_spend_has_no_repair_from_order_only_barriers(self):
        plan = plan_case(load_name("double_spend_lag.json"))
        self.assertEqual(plan["category"], "still_illegal_outcomes")
        self.assertEqual(plan["subset_class_counts"]["feasible"], 0)

    def test_barrier_can_leave_no_legal_replay(self):
        plan = plan_case(load_name("barrier_kills_replay.json"))
        self.assertEqual(plan["category"], "no_legal_replay_after_barriers")
        self.assertEqual(plan["audit"]["stats"]["complete_replay_count"], 0)

    def test_impossible_input_plan(self):
        plan = plan_case(load_name("impossible_cycle.json"))
        self.assertEqual(plan["category"], "impossible_input")

    def test_required_request_success_is_preserved(self):
        plan = plan_case(load_name("duplicate_recovery.json"))
        self.assertEqual(plan["category"], "plan_found")
        req = plan["audit"]["requests"][0]
        self.assertTrue(req["required"])
        self.assertTrue(req["has_success_outcome"])


class ReferenceOracleTests(unittest.TestCase):
    def test_all_orders_small_two_source_chain(self):
        case = load_case(
            {
                "sources": ["A", "B"],
                "events": [
                    {"id": "a1", "source": "A", "type": "note"},
                    {"id": "a2", "source": "A", "type": "note"},
                    {"id": "b1", "source": "B", "type": "note"},
                ],
            }
        )
        orders = enumerate_legal_total_orders(case)
        # A1<A2 and B1 free: 3 permutations.
        self.assertEqual(len(orders), 3)
        self.assertEqual([o["order"] for o in orders], [
            ["a1", "a2", "b1"],
            ["a1", "b1", "a2"],
            ["b1", "a1", "a2"],
        ])

    def test_full_matches_reference_on_double_spend(self):
        case = load_name("double_spend_lag.json")
        full = audit_case(case)
        ref = reference_audit(case)
        self.assertEqual(full["stats"]["complete_replay_count"], ref["stats"]["legal_complete_replay_count"])
        self.assertEqual(full["stats"]["complete_replay_count"], 20)
        self.assertEqual(full["shortest_problem_prefix"], ref["shortest_problem_prefix"])
        self.assertEqual({v["code"] for v in full["violations"]}, {v["code"] for v in ref["violations"]})

    def test_reference_applied_barrier_matches_full(self):
        case = load_name("repairable_transfer_barrier.json")
        bid = "b-global-durable-claim-before-receipt"
        full = audit_case(case, [bid])
        ref = reference_audit(case, [bid])
        self.assertEqual(full["category"], "safe")
        self.assertEqual(ref["category"], "safe")
        self.assertEqual(
            full["stats"]["complete_replay_count"],
            ref["stats"]["legal_complete_replay_count"],
        )
        self.assertEqual(full["stats"]["complete_replay_count"], 3)


class InputLimitTests(unittest.TestCase):
    def test_published_limits_are_enforced(self):
        six_sources = load_case({"sources": [f"s{i}" for i in range(6)], "events": []})
        self.assertTrue(any("at most 5" in x for x in six_sources.errors))

        eleven = load_case({"sources": ["A"], "events": [{"id": f"e{i}", "source": "A", "type": "note"} for i in range(11)]})
        self.assertTrue(any("more than 10" in x for x in eleven.errors))

        barriers = [{"id": f"b{i}", "cost": 1, "kind": "edge", "before": "e0", "after": "e1"} for i in range(11)]
        events = [
            {"id": "e0", "source": "A", "type": "note"},
            {"id": "e1", "source": "A", "type": "note"},
        ]
        too_many = load_case({"sources": ["A"], "events": events, "barriers": barriers})
        self.assertTrue(any("at most 10" in x for x in too_many.errors))


class CliTests(unittest.TestCase):
    def run_cli(self, script: str, case_name: str):
        path = ROOT / script
        case_path = CASES / case_name
        proc = subprocess.run(
            [sys.executable, "-I", str(path), str(case_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_audit_cli(self):
        report = self.run_cli("audit.py", "safe_single.json")
        self.assertEqual(report["category"], "safe")

    def test_plan_cli(self):
        report = self.run_cli("plan.py", "repairable_transfer_barrier.json")
        self.assertEqual(report["category"], "plan_found")
        self.assertEqual(report["cost"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
