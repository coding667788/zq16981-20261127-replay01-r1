from __future__ import annotations

import itertools
from typing import Any

from .engine import World, apply_event, message_id
from .model import Case


def _selected_barriers(case: Case, barrier_ids: list[str] | set[str] | tuple[str, ...] | None) -> list[dict[str, Any]]:
    wanted = set(barrier_ids or [])
    return [b for b in case.barriers if b["id"] in wanted]


def _order_allowed_by_static_edges(case: Case, order: tuple[str, ...], barriers: list[dict[str, Any]]) -> bool:
    pos = {eid: i for i, eid in enumerate(order)}

    # Per-source local log order.
    for events in case.source_events.values():
        ids = [e["id"] for e in events]
        positions = [pos[x] for x in ids]
        if positions != sorted(positions):
            return False

    # Explicit input edges.
    for edge in case.edges:
        if pos[edge["before"]] >= pos[edge["after"]]:
            return False

    # Candidate order barriers.
    for b in barriers:
        if b.get("kind") == "edge":
            if pos[str(b["before"])] >= pos[str(b["after"])]:
                return False

    # Send/receive matching.  A receive needs an earlier matching send.
    for e in case.events:
        if e.get("type") != "receive":
            continue
        sid = e.get("send") or e.get("send_id")
        if sid:
            if pos[str(sid)] >= pos[e["id"]]:
                return False
            continue
        mid = message_id(e)
        matching = [
            s["id"]
            for s in case.events
            if s.get("type") == "send" and message_id(s) == mid and pos[s["id"]] < pos[e["id"]]
        ]
        if not matching:
            return False
    return True


def _durable_barrier_ok(b: dict[str, Any], e: dict[str, Any], world: World) -> bool:
    if b.get("kind") != "require_durable" or b.get("event") != e["id"]:
        return True
    de = b.get("durable_event")
    # Static edge/order cannot be checked here without position; caller handles
    # durable_event as an implied order edge.
    key = b.get("key")
    if not key:
        return de is not None
    key = str(key)
    if str(b.get("scope", "local")) == "global":
        _, rec = world.durable_any(key)
        return rec is not None
    source = str(b.get("source") or e.get("source"))
    return key in world.dur.get(source, {})


def enumerate_legal_total_orders(
    case: Case,
    barrier_ids: list[str] | set[str] | tuple[str, ...] | None = None,
    max_events: int = 8,
) -> list[dict[str, Any]]:
    """Naive independent oracle: try every permutation of event IDs."""
    n = case.n_events
    if n > max_events:
        raise ValueError(f"reference enumeration supports at most {max_events} events, got {n}")
    barriers = _selected_barriers(case, barrier_ids)
    barrier_ids_set = {b["id"] for b in barriers}
    out: list[dict[str, Any]] = []

    for order in itertools.permutations([e["id"] for e in case.events]):
        if not _order_allowed_by_static_edges(case, order, barriers):
            continue

        pos = {eid: i for i, eid in enumerate(order)}
        # durable_event implies an order edge even when a key is also supplied.
        implied_bad = False
        for b in barriers:
            if b.get("kind") == "require_durable" and b.get("durable_event"):
                if pos[str(b["durable_event"])] >= pos[str(b["event"])]:
                    implied_bad = True
                    break
        if implied_bad:
            continue

        world = World(case.source_order)
        steps: list[dict[str, Any]] = []
        legal = True
        for eid in order:
            e = case.by_id[eid]
            for b in barriers:
                if b["id"] in barrier_ids_set and not _durable_barrier_ok(b, e, world):
                    legal = False
                    break
            if not legal:
                break
            result = apply_event(case, e, world)
            steps.append({"event": eid, **result})
        if legal:
            out.append({"order": list(order), "steps": steps, "world": world})
    return out


def reference_audit(
    case: Case,
    apply_barrier_ids: list[str] | set[str] | tuple[str, ...] | None = None,
    max_events: int = 8,
) -> dict[str, Any]:
    base = {
        "ok": False,
        "command": "audit",
        "case_id": case.raw.get("case_id", "credentialfence-case"),
        "mode": "reference",
        "applied_barriers": sorted(apply_barrier_ids or []),
        "requests": [],
        "violations": [],
        "stats": {"events": case.n_events},
    }
    if case.errors:
        base.update(category="impossible_input", input_errors=case.errors)
        return base

    try:
        orders = enumerate_legal_total_orders(case, apply_barrier_ids, max_events=max_events)
    except ValueError as exc:
        base.update(category="reference_too_large", reason=str(exc))
        return base

    outcome_values: dict[str, set[str]] = {rid: set() for rid in case.request_ids}
    outcome_witness: dict[tuple[str, str], list[str]] = {}
    violation_witness: dict[str, tuple[tuple[str, ...], dict[str, Any]]] = {}

    for item in orders:
        order = tuple(item["order"])
        for i, step in enumerate(item["steps"]):
            prefix = order[: i + 1]
            for obs in step.get("outcomes", []):
                rid = str(obs.get("request") or "")
                val = str(obs.get("outcome"))
                if rid:
                    outcome_values.setdefault(rid, set()).add(val)
                key = (rid, val)
                old = outcome_witness.get(key)
                if old is None or (len(prefix), prefix) < (len(old), tuple(old)):
                    outcome_witness[key] = list(prefix)
            for viol in step.get("violations", []):
                from .audit import _dedup_violation_key

                key = _dedup_violation_key(viol)
                old = violation_witness.get(key)
                if old is None or (len(prefix), prefix) < (len(old[0]), old[0]):
                    violation_witness[key] = (prefix, viol)

    requests_out = []
    for rid in case.request_ids:
        vals = sorted(outcome_values.get(rid, set()))
        requests_out.append(
            {
                "request": rid,
                "required": rid in case.required,
                "possible_outcomes": vals,
                "has_success_outcome": "success" in vals,
                "outcome_witnesses": {
                    val: {"prefix": outcome_witness[(rid, val)], "complete_order_kind": "reference_order"}
                    for val in vals
                    if (rid, val) in outcome_witness
                },
            }
        )

    violations_out = []
    for key, (prefix, viol) in violation_witness.items():
        item = {k: v for k, v in viol.items() if k != "kind"}
        item["dedup_key"] = key
        # The first matching enumerated complete order is an extension by construction.
        full_order = next((o["order"] for o in orders if prefix == tuple(o["order"][: len(prefix)])), None)
        item["witness"] = {
            "prefix": list(prefix),
            "prefix_length": len(prefix),
            "complete_order": full_order,
            "extendable_to_complete_legal_log": full_order is not None,
        }
        violations_out.append(item)
    violations_out.sort(key=lambda x: (x["witness"]["prefix_length"], x["witness"]["prefix"]))

    if not orders:
        category = "impossible_input" if not apply_barrier_ids else "no_legal_replay_after_barriers"
        base.update(ok=False, category=category, requests=requests_out, violations=violations_out)
    elif violations_out:
        base.update(ok=False, category="illegal_outcomes_possible", requests=requests_out, violations=violations_out)
    else:
        base.update(ok=True, category="safe", requests=requests_out, violations=[])

    base["shortest_problem_prefix"] = violations_out[0]["witness"]["prefix"] if violations_out else None
    base["stats"].update(
        {
            "legal_complete_replay_count": len(orders),
            "all_legal_orders": [o["order"] for o in orders],
        }
    )
    return base
