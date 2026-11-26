from __future__ import annotations

from typing import Any

from .model import Case
from .search import (
    MaskAnalysis,
    analyze_masks,
    build_dag,
    extension_from_node,
    selected_mask,
)


def find_graph_cycle(case: Case, extra_edges: list[dict[str, str]] | None = None) -> list[str] | None:
    adj: dict[str, set[str]] = {e["id"]: set() for e in case.events}
    for source_events in case.source_events.values():
        for a, b in zip(source_events, source_events[1:]):
            adj[a["id"]].add(b["id"])
    for edge in list(case.edges) + list(extra_edges or []):
        a, b = edge.get("before"), edge.get("after")
        if a in adj and b in adj:
            adj[str(a)].add(str(b))

    state: dict[str, int] = {}
    stack: list[str] = []
    cycle: list[str] | None = None

    def dfs(u: str) -> bool:
        nonlocal cycle
        state[u] = 1
        stack.append(u)
        for v in sorted(adj[u]):
            if state.get(v, 0) == 0:
                if dfs(v):
                    return True
            elif state.get(v) == 1:
                idx = stack.index(v)
                cycle = stack[idx:] + [v]
                return True
        stack.pop()
        state[u] = 2
        return False

    for u in sorted(adj):
        if state.get(u, 0) == 0 and dfs(u):
            return cycle
    return None


def _witness_payload(
    dag: Any,
    analysis: MaskAnalysis,
    sel: int,
    prefix: tuple[str, ...],
    node_id: int,
) -> dict[str, Any]:
    extension = extension_from_node(dag, analysis, sel, node_id)
    complete = list(prefix) + extension
    return {
        "prefix": list(prefix),
        "prefix_length": len(prefix),
        "extension": extension,
        "complete_order": complete,
        "extendable_to_complete_legal_log": len(complete) == len(dag.layers) - 1,
        "tie_break": "minimum (prefix length, lexicographic tuple of input event IDs)",
    }


def _terminal_outcome(case: Case, node: dict[str, Any], rid: str) -> dict[str, Any] | None:
    verify = None
    for e in case.events:
        if e.get("type") == "verify" and str(e.get("request") or e["id"]) == rid:
            verify = e
            break
    source = str(verify["source"]) if verify else case.source_order[0]
    world = node["world"]
    stored = world.get(source, f"result:{rid}", include_volatile=False)
    if isinstance(stored, dict):
        return {"kind": "outcome", "request": rid, "outcome": stored.get("outcome", "success"), "event": None, "terminal": True}
    vr = world.get(source, f"verify_result:{rid}")
    if isinstance(vr, dict):
        outcome = "success_pending_receipt" if vr.get("ok") else vr.get("code", "denied")
        return {"kind": "outcome", "request": rid, "outcome": outcome, "event": None, "terminal": True}
    if world.get(source, f"pending:{rid}") is not None:
        return {"kind": "outcome", "request": rid, "outcome": "pending_without_result", "event": None, "terminal": True}
    return None


def audit_case(
    case: Case,
    apply_barrier_ids: list[str] | set[str] | tuple[str, ...] | None = None,
    mode: str = "full",
    dag: Any | None = None,
    analysis: MaskAnalysis | None = None,
) -> dict[str, Any]:
    if mode == "reference":
        from .reference import reference_audit

        return reference_audit(case, apply_barrier_ids=apply_barrier_ids)

    base: dict[str, Any] = {
        "ok": not case.errors,
        "command": "audit",
        "case_id": case.raw.get("case_id", case.raw.get("id", "credentialfence-case")),
        "mode": mode,
        "schema": case.raw.get("schema"),
        "applied_barriers": sorted(apply_barrier_ids or []),
        "request_results": [],
        "violations": [],
        "stats": {},
    }
    if case.errors:
        base.update(
            category="impossible_input",
            possible=False,
            reason="invalid_input",
            input_errors=case.errors,
            warnings=case.warnings,
        )
        return base

    cycle = find_graph_cycle(case)
    if dag is None:
        dag = build_dag(case, case.barriers)
    if analysis is None:
        analysis = analyze_masks(dag)
    sel = selected_mask(case, list(apply_barrier_ids or []), case.barriers)
    selected_ids = [b["id"] for i, b in enumerate(case.barriers) if sel & (1 << i)]
    base["applied_barriers"] = selected_ids

    n_nodes = len(dag.nodes)
    counts = [0] * n_nodes
    best: list[tuple[str, ...] | None] = [None] * n_nodes
    counts[dag.start] = 1
    best[dag.start] = ()

    outcome_best: dict[tuple[str, str], tuple[tuple[str, ...], int, dict[str, Any]]] = {}
    violation_best: dict[str, tuple[tuple[str, ...], int, dict[str, Any]]] = {}

    def consider_outcome(prefix: tuple[str, ...], vid: int, obs: dict[str, Any]) -> None:
        rid = str(obs.get("request") or "")
        outcome = str(obs.get("outcome") or "unknown")
        key = (rid, outcome)
        old = outcome_best.get(key)
        if old is None or (len(prefix), prefix) < (len(old[0]), old[0]):
            outcome_best[key] = (prefix, vid, obs)

    def consider_violation(prefix: tuple[str, ...], vid: int, viol: dict[str, Any]) -> None:
        key = _dedup_violation_key(viol)
        old = violation_best.get(key)
        if old is None or (len(prefix), prefix) < (len(old[0]), old[0]):
            violation_best[key] = (prefix, vid, viol)

    for depth, layer in enumerate(dag.layers[:-1]):
        for uid in layer.values():
            u = dag.nodes[uid]
            upath = best[uid]
            for edge in u["edges"]:
                if sel & edge["block_mask"]:
                    continue
                counts[edge["v"]] += counts[uid]
                if upath is not None:
                    prefix = upath + (edge["event"],)
                    old_path = best[edge["v"]]
                    if old_path is None or prefix < old_path:
                        best[edge["v"]] = prefix
                    if (analysis.bwd[edge["v"]] >> sel) & 1:
                        for obs in edge["outcomes"]:
                            consider_outcome(prefix, edge["v"], obs)
                        for viol in edge["violations"]:
                            consider_violation(prefix, edge["v"], viol)

    final_layer = dag.layers[-1]
    complete_count = sum(counts[vid] for vid in final_layer.values())
    complete = complete_count > 0 and bool((analysis.bwd[dag.start] >> sel) & 1)
    baseline_complete = bool(analysis.bwd[dag.start] & 1)

    # Terminal outcomes for verify requests without publish/receipt observations.
    for vid in final_layer.values():
        if counts[vid] == 0 or best[vid] is None:
            continue
        node = dag.nodes[vid]
        for rid in case.request_ids:
            if any(k[0] == rid for k in outcome_best):
                continue
            obs = _terminal_outcome(case, node, rid)
            if obs:
                consider_outcome(best[vid] or (), vid, obs)

    requests_out: list[dict[str, Any]] = []
    for rid in case.request_ids:
        keys = [k for k in outcome_best if k[0] == rid]
        outcomes = sorted({k[1] for k in keys})
        witnesses = {}
        for key in sorted(keys):
            prefix, vid, obs = outcome_best[key]
            witnesses[key[1]] = _witness_payload(dag, analysis, sel, prefix, vid)
        verify_e = find_request_event(case, rid)
        requests_out.append(
            {
                "request": rid,
                "required": rid in case.required,
                "verify_event": verify_e,
                "possible_outcomes": outcomes,
                "has_success_outcome": "success" in outcomes,
                "outcome_witnesses": witnesses,
            }
        )

    violations_out: list[dict[str, Any]] = []
    for key, (prefix, vid, viol) in violation_best.items():
        item = {k: v for k, v in viol.items() if k != "kind"}
        item["dedup_key"] = key
        item["witness"] = _witness_payload(dag, analysis, sel, prefix, vid)
        violations_out.append(item)
    violations_out.sort(key=lambda x: (x["witness"]["prefix_length"], x["witness"]["prefix"]))

    shortest = violations_out[0]["witness"] if violations_out else None
    stats = {
        "events": case.n_events,
        "sources": case.n_sources,
        "candidate_barriers": len(case.barriers),
        "dag_nodes": len(dag.nodes),
        "persistent_state_buckets": dag.persistent_buckets,
        "persistent_equivalent_prefix_hits": dag.persistent_bucket_hits,
        "exact_equivalent_prefix_merges": dag.exact_state_merges,
        "complete_replay_count": complete_count,
        "search_merge": "full mode merges exact (source frontier, durable+volatile state) nodes and groups prefixes by (frontier, durable state)",
        "max_sources_limit": 5,
        "max_events_per_source_limit": 10,
        "max_barriers_limit": 10,
    }
    base.update(
        cycle=cycle,
        requests=requests_out,
        request_results=requests_out,
        violations=violations_out,
        shortest_problem_prefix=shortest["prefix"] if shortest else None,
        shortest_problem_witness=shortest,
        stats=stats,
    )

    if not baseline_complete:
        base.update(
            ok=False,
            category="impossible_input",
            possible=False,
            reason="no legal complete replay for original logs",
        )
    elif not complete:
        base.update(
            ok=False,
            category="no_legal_replay_after_barriers",
            possible=False,
            reason="selected persistence barriers/order edges leave no legal complete replay",
        )
    elif violations_out:
        base.update(
            ok=False,
            category="illegal_outcomes_possible",
            possible=True,
            reason="at least one legal complete replay violates a consumption/transfer constraint",
        )
    else:
        base.update(
            ok=True,
            category="safe",
            possible=True,
            reason="every legal complete replay satisfies the modeled constraints",
        )
    return base


def find_request_event(case: Case, rid: str) -> str | None:
    e = case.by_id.get(rid)
    if e and e.get("type") == "verify":
        return rid
    for x in case.events:
        if x.get("type") == "verify" and str(x.get("request") or x["id"]) == rid:
            return x["id"]
    return None


def _dedup_violation_key(v: dict[str, Any]) -> str:
    code = str(v.get("code", "violation"))
    req = v.get("request")
    right = v.get("right")
    if code == "double_valid_receipt":
        ids = tuple(sorted(v.get("receipt_ids") or []))
        return f"{code}:{right}:{ids}"
    if right is not None:
        return f"{code}:{req or ''}:{right}:{v.get('receipt') or ''}"
    if req is not None:
        return f"{code}:{req}"
    return f"{code}:{v.get('root') or ''}:{v.get('event') or ''}"
