from __future__ import annotations

from typing import Any

from .audit import audit_case
from .model import Case
from .search import analyze_masks, build_dag


def _mask_ids(case: Case, sel: int) -> list[str]:
    return [b["id"] for i, b in enumerate(case.barriers) if sel & (1 << i)]


def _mask_cost(case: Case, sel: int) -> int:
    return sum(int(b["cost"]) for i, b in enumerate(case.barriers) if sel & (1 << i))


def plan_case(case: Case) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ok": False,
        "command": "plan",
        "case_id": case.raw.get("case_id", case.raw.get("id", "credentialfence-case")),
        "selected_barriers": [],
        "cost": None,
        "required_requests": sorted(case.required),
    }
    if case.errors:
        result.update(category="impossible_input", reason="invalid_input", input_errors=case.errors)
        return result

    dag = build_dag(case, case.barriers)
    analysis = analyze_masks(dag)
    m = analysis.m
    complete_masks = analysis.bwd[dag.start]
    baseline_complete = bool(complete_masks & 1)
    if not baseline_complete:
        audit = audit_case(case, [])
        result.update(category="impossible_input", reason="no legal complete replay for original logs", audit=audit)
        return result

    required = sorted(case.required)
    required_ok = analysis.all_bits
    missing_by_mask: dict[int, list[str]] = {}
    for rid in required:
        required_ok &= analysis.request_success_masks.get(rid, 0)

    safe_masks = analysis.all_bits & ~analysis.unsafe_masks
    safe_complete = safe_masks & complete_masks
    feasible_bits = safe_complete & required_ok

    subset_results: list[dict[str, Any]] = []
    feasible: list[dict[str, Any]] = []
    safe_no_replay: list[dict[str, Any]] = []
    missing_required: list[dict[str, Any]] = []
    unsafe_plans: list[dict[str, Any]] = []

    selection_count = 1 << m
    for sel in range(selection_count):
        ids = _mask_ids(case, sel)
        cost = _mask_cost(case, sel)
        complete = bool((complete_masks >> sel) & 1)
        unsafe = bool((analysis.unsafe_masks >> sel) & 1)
        missing = [rid for rid in required if not ((analysis.request_success_masks.get(rid, 0) >> sel) & 1)]
        if not complete:
            status = "no_legal_replay"
        elif unsafe:
            status = "unsafe"
        elif missing:
            status = "safe_but_missing_required_success"
        else:
            status = "feasible"
        item = {"mask": sel, "barriers": ids, "cost": cost, "status": status, "missing_required": missing}
        subset_results.append(item)
        if status == "feasible":
            feasible.append(item)
        elif status == "no_legal_replay" and not unsafe:
            safe_no_replay.append(item)
        elif status == "safe_but_missing_required_success":
            missing_required.append(item)
        elif status == "unsafe":
            unsafe_plans.append(item)

    feasible.sort(key=lambda x: (x["cost"], tuple(x["barriers"])))
    safe_no_replay.sort(key=lambda x: (x["cost"], tuple(x["barriers"])))
    missing_required.sort(key=lambda x: (x["cost"], tuple(x["barriers"])))

    counts = {
        "subsets_evaluated": selection_count,
        "feasible": len(feasible),
        "no_legal_replay": sum(1 for x in subset_results if x["status"] == "no_legal_replay"),
        "unsafe": len(unsafe_plans),
        "safe_but_missing_required_success": len(missing_required),
    }
    result["subset_class_counts"] = counts
    result["feasible_plans"] = feasible[:10]
    result["subset_results"] = subset_results

    if feasible:
        chosen = feasible[0]
        audit = audit_case(case, chosen["barriers"], dag=dag, analysis=analysis)
        result.update(
            ok=True,
            category="plan_found",
            selected_barriers=chosen["barriers"],
            cost=chosen["cost"],
            selection_rule="minimum total cost; ties broken by lexicographic barrier IDs",
            audit=audit,
        )
        return result

    # No feasible repair.  Distinguish the three requested failure classes.
    if safe_complete and not (safe_complete & required_ok):
        chosen = missing_required[0] if missing_required else None
        audit_ids = chosen["barriers"] if chosen else [b["id"] for b in case.barriers]
        audit = audit_case(case, audit_ids, dag=dag, analysis=analysis)
        result.update(
            category="required_success_unreachable",
            reason="barriers can make replays safe but no selection preserves success for every required request",
            selected_barriers=audit_ids,
            cost=_mask_cost(case, selected_mask_from_ids(case, audit_ids)),
            audit=audit,
        )
        return result

    if safe_no_replay:
        chosen = safe_no_replay[0]
        audit = audit_case(case, chosen["barriers"], dag=dag, analysis=analysis)
        result.update(
            category="no_legal_replay_after_barriers",
            reason="the cheapest safety-closing selection leaves no legal complete replay",
            selected_barriers=chosen["barriers"],
            cost=chosen["cost"],
            audit=audit,
        )
        return result

    # There is at least one complete unsafe mask and no complete safe mask.
    diagnostic_ids = [b["id"] for b in case.barriers]
    full_sel = selection_count - 1
    if (complete_masks >> full_sel) & 1 and (analysis.unsafe_masks >> full_sel) & 1:
        audit_ids = diagnostic_ids
    else:
        unsafe_plans.sort(key=lambda x: (-len(x["barriers"]), -x["cost"]))
        audit_ids = unsafe_plans[0]["barriers"] if unsafe_plans else []
    audit = audit_case(case, audit_ids)
    result.update(
        category="still_illegal_outcomes",
        reason="no barrier subset has a complete replay set free of the modeled illegal outcomes",
        selected_barriers=audit_ids,
        cost=_mask_cost(case, selected_mask_from_ids(case, audit_ids)),
        audit=audit,
    )
    return result


def selected_mask_from_ids(case: Case, ids: list[str]) -> int:
    wanted = set(ids)
    return sum(1 << i for i, b in enumerate(case.barriers) if b["id"] in wanted)
