from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import World, apply_event, available_events, initial_progress, is_completed
from .model import Case


@dataclass
class Dag:
    nodes: list[dict[str, Any]]
    layers: list[dict[tuple[Any, ...], int]]
    start: int
    persistent_buckets: int
    candidate_barriers: list[dict[str, Any]]
    exact_state_merges: int = 0
    persistent_bucket_hits: int = 0


def barrier_block_mask(
    case: Case,
    candidates: list[dict[str, Any]],
    barrier_index: dict[str, int],
    e: dict[str, Any],
    progress: tuple[int, ...],
    world: World,
) -> int:
    mask = 0
    for i, b in enumerate(candidates):
        bidx = 1 << i
        if b.get("kind") == "edge":
            if b.get("after") == e["id"] and not is_completed(case, progress, str(b.get("before"))):
                mask |= bidx
        elif b.get("kind") == "require_durable" and b.get("event") == e["id"]:
            ok = True
            de = b.get("durable_event")
            if de is not None and not is_completed(case, progress, str(de)):
                ok = False
            key = b.get("key")
            if ok and key:
                key = str(key)
                scope = str(b.get("scope", "local"))
                if scope == "global":
                    rec, _ = world.durable_any(key)
                    ok = rec is not None
                else:
                    source = str(b.get("source") or e.get("source"))
                    ok = key in world.dur.get(source, {})
            if not ok:
                mask |= bidx
    return mask


def build_dag(case: Case, candidates: list[dict[str, Any]] | None = None) -> Dag:
    if candidates is None:
        candidates = case.barriers
    barrier_index = {b["id"]: i for i, b in enumerate(candidates)}
    start_world = World(case.source_order)
    start_node: dict[str, Any] = {
        "id": 0,
        "depth": 0,
        "progress": initial_progress(case),
        "world": start_world,
        "edges": [],
    }
    nodes: list[dict[str, Any]] = [start_node]
    start_key = (start_node["progress"], start_world.fingerprint())
    layers: list[dict[tuple[Any, ...], int]] = [{start_key: 0}]
    persistent_keys: set[tuple[Any, ...]] = {(start_node["progress"], start_world.durable_fingerprint())}
    exact_state_merges = 0
    persistent_bucket_hits = 0

    for depth in range(case.n_events):
        nxt: dict[tuple[Any, ...], int] = {}
        for uid in list(layers[depth].values()):
            u = nodes[uid]
            progress: tuple[int, ...] = u["progress"]
            world: World = u["world"]
            for e in available_events(case, progress):
                si = case.source_index[str(e["source"])]
                p2_list = list(progress)
                p2_list[si] += 1
                p2 = tuple(p2_list)
                w2 = world.clone()
                applied = apply_event(case, e, w2)
                key = (p2, w2.fingerprint())
                pkey = (p2, w2.durable_fingerprint())
                if pkey in persistent_keys:
                    persistent_bucket_hits += 1
                else:
                    persistent_keys.add(pkey)
                if key in nxt:
                    exact_state_merges += 1
                    vid = nxt[key]
                    v = nodes[vid]
                else:
                    vid = len(nodes)
                    v = {"id": vid, "depth": depth + 1, "progress": p2, "world": w2, "edges": [], "bucket_key": pkey}
                    nodes.append(v)
                    nxt[key] = vid
                block_mask = barrier_block_mask(case, candidates, barrier_index, e, progress, world)
                edge = {
                    "u": uid,
                    "v": vid,
                    "event": e["id"],
                    "block_mask": block_mask,
                    "violations": applied["violations"],
                    "outcomes": applied["outcomes"],
                }
                u["edges"].append(edge)
        layers.append(nxt)
    return Dag(
        nodes=nodes,
        layers=layers,
        start=0,
        persistent_buckets=len(persistent_keys),
        candidate_barriers=candidates,
        exact_state_merges=exact_state_merges,
        persistent_bucket_hits=persistent_bucket_hits,
    )


def allowed_mask_table(m: int) -> list[int]:
    selection_count = 1 << m
    table = []
    for blocked in range(1 << m):
        bits = 0
        for sel in range(selection_count):
            if sel & blocked == 0:
                bits |= 1 << sel
        table.append(bits)
    return table


@dataclass
class MaskAnalysis:
    m: int
    all_bits: int
    allowed: list[int]
    fwd: list[int]
    bwd: list[int]
    unsafe_masks: int
    violation_masks: dict[str, int]
    request_success_masks: dict[str, int]


def analyze_masks(dag: Dag) -> MaskAnalysis:
    m = len(dag.candidate_barriers)
    selection_count = 1 << m
    all_bits = (1 << selection_count) - 1
    allowed = allowed_mask_table(m)
    n = len(dag.nodes)
    fwd = [0] * n
    bwd = [0] * n
    fwd[dag.start] = all_bits

    for depth, layer in enumerate(dag.layers[:-1]):
        for uid in layer.values():
            f = fwd[uid]
            if not f:
                continue
            u = dag.nodes[uid]
            for edge in u["edges"]:
                reach = f & allowed[edge["block_mask"]]
                if reach:
                    fwd[edge["v"]] |= reach

    final_layer = dag.layers[-1] if dag.layers else {}
    for vid in final_layer.values():
        bwd[vid] = all_bits

    unsafe_masks = 0
    violation_masks: dict[str, int] = {}
    request_success_masks: dict[str, int] = {r: 0 for r in []}

    for depth in range(len(dag.layers) - 2, -1, -1):
        layer = dag.layers[depth]
        for uid in layer.values():
            u = dag.nodes[uid]
            backward = 0
            for edge in u["edges"]:
                am = allowed[edge["block_mask"]]
                complete_edge_masks = bwd[edge["v"]] & am
                backward |= complete_edge_masks
                forward_complete = fwd[uid] & am & bwd[edge["v"]]
                if forward_complete:
                    for viol in edge["violations"]:
                        unsafe_masks |= forward_complete
                        vkey = _violation_mask_key(viol)
                        violation_masks[vkey] = violation_masks.get(vkey, 0) | forward_complete
                    for obs in edge["outcomes"]:
                        rid = obs.get("request")
                        if rid and (obs.get("success_marker") or obs.get("outcome") == "success"):
                            request_success_masks[str(rid)] = request_success_masks.get(str(rid), 0) | forward_complete
            bwd[uid] = backward

    return MaskAnalysis(
        m=m,
        all_bits=all_bits,
        allowed=allowed,
        fwd=fwd,
        bwd=bwd,
        unsafe_masks=unsafe_masks,
        violation_masks=violation_masks,
        request_success_masks=request_success_masks,
    )


def _violation_mask_key(v: dict[str, Any]) -> str:
    code = v.get("code", "violation")
    right = v.get("right")
    req = v.get("request")
    if code == "double_valid_receipt":
        return f"{code}:{right}"
    if right is not None:
        return f"{code}:{req or ''}:{right}"
    if req is not None:
        return f"{code}:{req}"
    return f"{code}:{v.get('root') or v.get('event')}"


def selected_mask(case: Case, selected_ids: list[str] | set[str] | None, candidates: list[dict[str, Any]]) -> int:
    if not selected_ids:
        return 0
    wanted = set(selected_ids)
    mask = 0
    for i, b in enumerate(candidates):
        if b["id"] in wanted:
            mask |= 1 << i
    missing = wanted - {b["id"] for b in candidates}
    if missing:
        raise ValueError(f"unknown barrier ids: {sorted(missing)}")
    return mask


def extension_from_node(dag: Dag, analysis: MaskAnalysis, sel: int, node_id: int) -> list[str]:
    suffix: list[str] = []
    uid = node_id
    while dag.nodes[uid]["depth"] < len(dag.layers) - 1:
        choices = []
        for edge in dag.nodes[uid]["edges"]:
            if sel & edge["block_mask"]:
                continue
            if (analysis.bwd[edge["v"]] >> sel) & 1:
                choices.append(edge["event"])
        if not choices:
            break
        # Deterministic extension; prefix tie-breaking is handled separately.
        eid = min(choices)
        edge = next(x for x in dag.nodes[uid]["edges"] if x["event"] == eid and not (sel & x["block_mask"]))
        suffix.append(eid)
        uid = edge["v"]
    return suffix
