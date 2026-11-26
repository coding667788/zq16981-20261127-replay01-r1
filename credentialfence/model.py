from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

EVENT_TYPES = {
    "note",
    "announce_credential",
    "split",
    "transfer_claim",
    "persist",
    "persist_claim",
    "persist_ack",
    "send",
    "receive",
    "verify",
    "persist_receipt",
    "publish",
    "crash",
    "recover",
}

MAX_SOURCES = 5
MAX_EVENTS_PER_SOURCE = 10
MAX_BARRIERS = 10


class InputError(ValueError):
    pass


def read_json_path(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    with p.open("r", encoding="utf-8-sig") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise InputError("top-level JSON value must be an object")
    return data


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def scope_set(value: Any) -> frozenset[str]:
    if value is None:
        return frozenset()
    if isinstance(value, str):
        return frozenset({value})
    return frozenset(str(x) for x in value)


@dataclass
class Case:
    raw: dict[str, Any]
    source_order: list[str]
    events: list[dict[str, Any]]
    by_id: dict[str, dict[str, Any]]
    source_events: dict[str, list[dict[str, Any]]]
    source_index: dict[str, int]
    credentials: dict[str, dict[str, Any]]
    edges: list[dict[str, str]]
    barriers: list[dict[str, Any]]
    required: set[str]
    request_ids: list[str]
    event_position: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def n_events(self) -> int:
        return len(self.events)

    @property
    def n_sources(self) -> int:
        return len(self.source_order)

    def credential(self, cid: str | None) -> dict[str, Any] | None:
        if not cid:
            return None
        return self.credentials.get(cid)

    def root_of(self, cred_id: str | None) -> str | None:
        cred = self.credential(cred_id)
        if cred is None:
            return cred_id
        return str(cred.get("root") or cred.get("root_id") or cred.get("parent_root") or cred["id"])

    def right_of(self, cred_id: str | None) -> str:
        cred = self.credential(cred_id)
        if cred is None:
            root = cred_id or "unknown"
            return f"right:{root}"
        root = str(cred.get("root") or cred.get("root_id") or cred["id"])
        return str(cred.get("right_id") or cred.get("consumption_right") or f"right:{root}")


def _normalize_credential(c: dict[str, Any]) -> dict[str, Any]:
    cid = str(c["id"])
    out = dict(c)
    out["id"] = cid
    out.setdefault("kind", "root" if not c.get("root") and not c.get("parent") else "child")
    if out.get("kind") == "root":
        out.setdefault("root", cid)
    else:
        out.setdefault("root", out.get("parent_root") or out.get("root") or out.get("parent") or cid)
    out.setdefault("right_id", out.get("consumption_right") or f"right:{out['root']}")
    if "scope" not in out and "regions" in out:
        out["scope"] = out["regions"]
    out["_scope"] = sorted(scope_set(out.get("scope")))
    out.setdefault("holder", out.get("owner", "unknown-holder"))
    out.setdefault("seq", out.get("sequence", 0))
    out.setdefault("gen", out.get("generation", out.get("issuance_generation", 0)))
    out.setdefault("signature_valid", out.get("valid_signature", True))
    return out


def _flatten_logs(data: dict[str, Any]) -> dict[str, Any]:
    """Accept either flat events[] or grouped logs/log_sources structures."""
    if isinstance(data.get("events"), list):
        return data
    logs = data.get("logs") or data.get("log_sources") or data.get("sources_events")
    if logs is None:
        return data
    flattened: list[dict[str, Any]] = []
    source_names: list[str] = []
    if isinstance(logs, dict):
        items = [{"source": k, "events": v} for k, v in logs.items()]
    elif isinstance(logs, list):
        items = logs
    else:
        return data

    for i, log in enumerate(items):
        if isinstance(log, list):
            source = f"S{i}"
            entries = log
        elif isinstance(log, dict):
            source = str(log.get("source") or log.get("id") or log.get("name") or f"S{i}")
            entries = log.get("events") or log.get("entries") or log.get("log") or []
            if not isinstance(entries, list):
                entries = []
        else:
            continue
        source_names.append(source)
        for e in entries:
            if isinstance(e, dict):
                item = dict(e)
                item.setdefault("source", source)
                flattened.append(item)
    out = dict(data)
    out["events"] = flattened
    if not isinstance(out.get("sources"), list) and source_names:
        out["sources"] = source_names
    return out


def load_case(data: dict[str, Any] | str | Path) -> Case:
    if not isinstance(data, dict):
        data = read_json_path(data)  # type: ignore[arg-type]
    data = _flatten_logs(data)

    errors: list[str] = []
    warnings: list[str] = []

    raw_events = data.get("events")
    if not isinstance(raw_events, list):
        raise InputError("input must contain an 'events' array or grouped 'logs'")

    events: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    for i, raw_e in enumerate(raw_events):
        if not isinstance(raw_e, dict):
            errors.append(f"events[{i}] must be an object")
            continue
        e = dict(raw_e)
        eid = e.get("id")
        if not isinstance(eid, str) or not eid:
            errors.append(f"events[{i}] is missing string id")
            eid = f"<event-{i}>"
            e["id"] = eid
        if eid in by_id:
            errors.append(f"duplicate event id: {eid}")
        e["input_index"] = i
        if "type" not in e:
            et = e.get("event_type")
            if et is None and e.get("kind") in EVENT_TYPES:
                et = e.get("kind")
            e["type"] = et or "note"
        if e["type"] not in EVENT_TYPES:
            errors.append(f"{eid}: unsupported event type {e['type']!r}")
        if not e.get("source"):
            errors.append(f"{eid}: missing source")
        events.append(e)
        by_id[eid] = e

    declared_sources = data.get("sources")
    if isinstance(declared_sources, list) and declared_sources:
        source_order = [str(s) for s in declared_sources]
    else:
        source_order = []
        for e in events:
            s = str(e.get("source"))
            if s and s not in source_order:
                source_order.append(s)

    unknown_sources = sorted({str(e.get("source")) for e in events if e.get("source")} - set(source_order))
    if unknown_sources:
        source_order.extend(unknown_sources)
    if len(source_order) > MAX_SOURCES:
        errors.append(f"at most {MAX_SOURCES} log sources are supported")

    source_events: dict[str, list[dict[str, Any]]] = {s: [] for s in source_order}
    for e in events:
        s = str(e.get("source"))
        if s in source_events:
            source_events[s].append(e)
    for s in source_order:
        if len(source_events[s]) > MAX_EVENTS_PER_SOURCE:
            errors.append(f"source {s!r} has more than {MAX_EVENTS_PER_SOURCE} events")

    credentials: dict[str, dict[str, Any]] = {}
    for i, raw_c in enumerate(as_list(data.get("credentials"))):
        if not isinstance(raw_c, dict) or "id" not in raw_c:
            errors.append(f"credentials[{i}] must be an object with id")
            continue
        c = _normalize_credential(raw_c)
        if c["id"] in credentials:
            errors.append(f"duplicate credential id: {c['id']}")
        credentials[c["id"]] = c

    edges: list[dict[str, str]] = []
    for i, raw_edge in enumerate(as_list(data.get("edges"))):
        if not isinstance(raw_edge, dict):
            errors.append(f"edges[{i}] must be an object")
            continue
        before = raw_edge.get("before") or raw_edge.get("from")
        after = raw_edge.get("after") or raw_edge.get("to")
        if not before or not after:
            errors.append(f"edges[{i}] needs before/after")
            continue
        edges.append({"before": str(before), "after": str(after)})
    for edge in edges:
        if edge["before"] not in by_id:
            errors.append(f"edge before unknown event: {edge['before']}")
        if edge["after"] not in by_id:
            errors.append(f"edge after unknown event: {edge['after']}")

    barriers: list[dict[str, Any]] = []
    for i, raw_b in enumerate(as_list(data.get("barriers"))):
        if not isinstance(raw_b, dict):
            errors.append(f"barriers[{i}] must be an object")
            continue
        b = dict(raw_b)
        bid = str(b.get("id") or f"barrier-{i+1}")
        b["id"] = bid
        try:
            b["cost"] = int(b.get("cost", 1))
        except (TypeError, ValueError):
            errors.append(f"barrier {bid}: cost must be integer")
            b["cost"] = 1
        if b["cost"] < 0:
            errors.append(f"barrier {bid}: cost must be non-negative")
        kind = b.get("kind") or b.get("type")
        if kind in {"edge", "order", "order_edge"}:
            b["kind"] = "edge"
            b.setdefault("before", b.get("from"))
            b.setdefault("after", b.get("to"))
            if b.get("before") not in by_id or b.get("after") not in by_id:
                errors.append(f"barrier {bid}: edge endpoints must be existing event ids")
        elif kind in {"require_durable", "persistence_condition", "durable"}:
            b["kind"] = "require_durable"
            target = b.get("event") or b.get("target")
            if target not in by_id:
                errors.append(f"barrier {bid}: event must reference an existing event id")
            if not b.get("key") and not b.get("durable_event"):
                errors.append(f"barrier {bid}: require_durable needs key or durable_event")
            de = b.get("durable_event")
            if de is not None and de not in by_id:
                errors.append(f"barrier {bid}: durable_event must be an existing event id")
        else:
            errors.append(f"barrier {bid}: unsupported kind/type {kind!r}")
        barriers.append(b)
    if len(barriers) > MAX_BARRIERS:
        errors.append(f"at most {MAX_BARRIERS} candidate barriers are supported")
    if len({b['id'] for b in barriers}) != len(barriers):
        errors.append("barrier ids must be unique")

    request_ids: list[str] = []
    required: set[str] = set()
    req_entries = data.get("requests")
    if isinstance(req_entries, list):
        for r in req_entries:
            if isinstance(r, str):
                rid = r
                is_required = False
            elif isinstance(r, dict) and r.get("id"):
                rid = str(r["id"])
                is_required = bool(r.get("required", False))
            else:
                errors.append("requests entries must be ids or {id, required}")
                continue
            request_ids.append(rid)
            if is_required:
                required.add(rid)
    for e in events:
        rid = e.get("request") or (e["id"] if e["type"] == "verify" and not e.get("request") else None)
        if rid and rid not in request_ids:
            request_ids.append(str(rid))
        if e["type"] == "verify" and e.get("required"):
            required.add(str(rid or e["id"]))
    for rid in required:
        if rid not in request_ids:
            request_ids.append(rid)

    source_index = {s: i for i, s in enumerate(source_order)}
    case = Case(
        raw=data,
        source_order=source_order,
        events=events,
        by_id=by_id,
        source_events=source_events,
        source_index=source_index,
        credentials=credentials,
        edges=edges,
        barriers=barriers,
        required=required,
        request_ids=request_ids,
        errors=errors,
        warnings=warnings,
    )
    for source_events_list in source_events.values():
        for pos, e in enumerate(source_events_list):
            case.event_position[e["id"]] = pos
    validate_references(case)
    return case


def validate_references(case: Case) -> None:
    for e in case.events:
        eid = e["id"]
        for field_name in ("credential", "credential_id"):
            cid = e.get(field_name)
            if cid is not None and cid not in case.credentials:
                case.errors.append(f"{eid}: unknown credential {cid}")
        rid = e.get("request")
        if rid is not None and rid not in case.request_ids:
            # Request ids are derived lazily above; this should not normally happen.
            case.request_ids.append(str(rid))
        sid = e.get("send") or e.get("send_id")
        if sid is not None and sid not in case.by_id:
            case.errors.append(f"{eid}: unknown send event {sid}")
        if e["type"] == "receive":
            mid = e.get("message") or e.get("message_id")
            sid = e.get("send") or e.get("send_id")
            if sid is None and mid is None:
                case.errors.append(f"{eid}: receive needs message/message_id or send")
            elif sid is not None:
                send = case.by_id.get(str(sid))
                if send and send.get("type") != "send":
                    case.errors.append(f"{eid}: send reference {sid} is not a send event")
            elif not any(s.get("type") == "send" and (s.get("message") or s.get("message_id")) == mid for s in case.events):
                case.errors.append(f"{eid}: no send event matches message {mid!r}")


def load_case_file(path: str | Path) -> Case:
    return load_case(read_json_path(path))
