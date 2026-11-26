from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any

from .model import Case, scope_set


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


class World:
    """Mutable replay state with copy-on-write source maps.

    Durable maps survive crash(); volatile maps do not.  A cloned world shares
    unchanged source dictionaries with its parent until the first write to that
    source, which keeps the 5x10 exhaustive prefix graph inexpensive.
    """

    def __init__(self, sources: list[str]):
        self.sources = list(sources)
        self.vol: dict[str, dict[str, Any]] = {s: {} for s in sources}
        self.dur: dict[str, dict[str, Any]] = {s: {} for s in sources}
        self._vol_copied: dict[str, bool] = {s: True for s in sources}
        self._dur_copied: dict[str, bool] = {s: True for s in sources}
        self._fp_cache: str | None = None
        self._dfp_cache: str | None = None

    def clone(self) -> "World":
        w = World.__new__(World)
        w.sources = self.sources
        # Share source maps; copy them only if this branch writes them.
        w.vol = {s: self.vol[s] for s in self.sources}
        w.dur = {s: self.dur[s] for s in self.sources}
        w._vol_copied = {s: False for s in self.sources}
        w._dur_copied = {s: False for s in self.sources}
        # Caches remain valid for the shared maps; any copy-on-write setter clears them.
        w._fp_cache = self._fp_cache
        w._dfp_cache = self._dfp_cache
        return w

    def _ensure_vol_writable(self, source: str) -> None:
        if not self._vol_copied.get(source, True):
            self.vol[source] = dict(self.vol.get(source, {}))
            self._vol_copied[source] = True
            self._fp_cache = None

    def _ensure_dur_writable(self, source: str) -> None:
        if not self._dur_copied.get(source, True):
            self.dur[source] = dict(self.dur.get(source, {}))
            self._dur_copied[source] = True
            self._fp_cache = None
            self._dfp_cache = None

    def fingerprint(self) -> str:
        if self._fp_cache is None:
            self._fp_cache = canonical({"v": self.vol, "d": self.dur})
        return self._fp_cache

    def durable_fingerprint(self) -> str:
        if self._dfp_cache is None:
            self._dfp_cache = canonical(self.dur)
        return self._dfp_cache

    def get(self, source: str, key: str, include_volatile: bool = True) -> Any:
        if key in self.dur.get(source, {}):
            return self.dur[source][key]
        if include_volatile and key in self.vol.get(source, {}):
            return self.vol[source][key]
        return None

    def durable_any(self, key: str) -> tuple[str | None, Any]:
        for s in self.sources:
            if key in self.dur.get(s, {}):
                return s, self.dur[s][key]
        return None, None

    def set_v(self, source: str, key: str, value: Any) -> None:
        self._ensure_vol_writable(source)
        self.vol.setdefault(source, {})[key] = value
        self._fp_cache = None

    def set_d(self, source: str, key: str, value: Any) -> None:
        self._ensure_dur_writable(source)
        self.dur.setdefault(source, {})[key] = value
        self._fp_cache = None
        self._dfp_cache = None

    def copy_to_durable(self, source: str, keys: list[str]) -> None:
        changed = False
        for key in keys:
            if key in self.vol.get(source, {}):
                self._ensure_dur_writable(source)
                self.set_d(source, key, copy.deepcopy(self.vol[source][key]))
                changed = True
        if changed:
            self._fp_cache = None
            self._dfp_cache = None

    def crash(self, source: str) -> None:
        self.vol[source] = {}
        self._vol_copied[source] = True
        self._fp_cache = None

    def find_receipt(self, receipt_id: str) -> tuple[str | None, dict[str, Any] | None]:
        key = f"receipt:{receipt_id}"
        for s in self.sources:
            rec = self.dur.get(s, {}).get(key)
            if isinstance(rec, dict):
                return s, rec
        return None, None

    def all_valid_receipts(self, right: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for s in self.sources:
            for k, rec in self.dur.get(s, {}).items():
                if k.startswith("receipt:") and isinstance(rec, dict) and rec.get("right") == right and rec.get("valid"):
                    out.append(rec)
        # Deduplicate replicated copies of the same receipt id.
        uniq: dict[str, dict[str, Any]] = {}
        for r in out:
            uniq[str(r.get("receipt_id"))] = r
        return list(uniq.values())


def event_ref_name(e: dict[str, Any], *names: str, default: Any = None) -> Any:
    for n in names:
        if n in e and e[n] is not None:
            return e[n]
    return default


def message_id(e: dict[str, Any]) -> str | None:
    mid = e.get("message") or e.get("message_id")
    return str(mid) if mid is not None else None


def find_verify_event(case: Case, request_id: str | None) -> dict[str, Any] | None:
    if request_id and request_id in case.by_id and case.by_id[request_id].get("type") == "verify":
        return case.by_id[request_id]
    for e in case.events:
        if e.get("type") == "verify" and str(e.get("request") or e["id"]) == request_id:
            return e
    return None


def build_claim_record(case: Case, ref_event: dict[str, Any]) -> dict[str, Any]:
    e = ref_event
    tid = str(e.get("transfer") or e.get("transfer_id") or e["id"])
    cid = event_ref_name(e, "credential", "credential_id")
    cred = case.credentials.get(str(cid)) if cid is not None else None
    root = case.root_of(str(cid)) if cid is not None else None
    right = case.right_of(str(cid)) if cid is not None else "right:unknown"
    scope = sorted(scope_set(e.get("scope", e.get("regions", cred.get("_scope") if cred else None))))
    return {
        "transfer_id": tid,
        "credential": cid,
        "root": root,
        "right": right,
        "from_holder": e.get("from_holder") or e.get("from") or e.get("issuer"),
        "to_holder": e.get("to_holder") or e.get("to") or e.get("holder"),
        "holder": e.get("holder") or e.get("to_holder") or e.get("to"),
        "scope": scope,
        "seq": e.get("seq", e.get("sequence", cred.get("seq") if cred else 0)),
        "gen": e.get("gen", e.get("generation", cred.get("gen") if cred else 0)),
        "signature_valid": bool(e.get("signature_valid", e.get("valid_signature", True))),
        "revoked": bool(e.get("revoked", False)),
        "expired": bool(e.get("expired", False)),
        "status": e.get("status"),
        "ack_required": bool(e.get("ack_required", False)),
        "source_event": e["id"],
    }


def _scope_ok(requested: frozenset[str], allowed: frozenset[str]) -> bool:
    if not requested or not allowed:
        return True
    return requested <= allowed


def evaluate_authorization(
    case: Case,
    world: World,
    source: str,
    event: dict[str, Any],
) -> dict[str, Any]:
    """Return baseline decision and safety issues.

    Baseline replicas may use volatile state; safety issues mark facts that are
    not durable enough to survive a crash/replica failover.
    """
    request_id = str(event.get("request") or event.get("request_id") or "") or None
    verify = find_verify_event(case, request_id)
    ctx_event = verify or event
    cid = event_ref_name(event, "credential", "credential_id") or event_ref_name(ctx_event, "credential", "credential_id")
    cred = case.credential(str(cid)) if cid is not None else None
    result: dict[str, Any] = {
        "ok": False,
        "reason": "unknown_credential",
        "code": "denied_unknown_credential",
        "credential": cid,
        "request": request_id,
        "safety_issues": [],
        "transfer": None,
        "right": case.right_of(str(cid)) if cid is not None else "right:unknown",
        "root": case.root_of(str(cid)) if cid is not None else None,
    }
    if cred is None:
        return result

    result["right"] = case.right_of(cred["id"])
    result["root"] = case.root_of(cred["id"])

    sig_ok = bool(cred.get("signature_valid", True)) and bool(ctx_event.get("signature_valid", event.get("signature_valid", True)))
    if not sig_ok:
        result.update(reason="invalid signature", code="denied_invalid_signature")
        return result

    presented_seq = ctx_event.get("seq", ctx_event.get("sequence"))
    presented_gen = ctx_event.get("gen", ctx_event.get("generation"))
    if presented_seq is not None and int(presented_seq) != int(cred.get("seq", 0)):
        result.update(reason="sequence mismatch", code="denied_stale_sequence")
        return result
    if presented_gen is not None and int(presented_gen) != int(cred.get("gen", 0)):
        result.update(reason="issuance generation mismatch", code="denied_wrong_generation")
        return result

    requested_scope = scope_set(ctx_event.get("scope", event.get("scope")))
    region = ctx_event.get("region", event.get("region"))
    if region is not None:
        requested_scope |= {str(region)}
    cred_scope = frozenset(cred.get("_scope", []))
    if not _scope_ok(requested_scope, cred_scope):
        result.update(reason="requested scope exceeds credential scope", code="denied_scope_narrowing")
        return result

    # If a split event exists for this root, this node must know the split.
    root = result["root"]
    split_events = [x for x in case.events if x.get("type") == "split" and str(x.get("root") or x.get("credential")) == root]
    if split_events and cred.get("kind") != "root":
        split_rec = world.get(source, f"split:{root}")
        if split_rec is None:
            result.update(reason="atomic split is not known on this node", code="denied_split_unknown")
            return result

    holder = ctx_event.get("holder", event.get("holder"))
    transfer_id = ctx_event.get("transfer") or event.get("transfer") or ctx_event.get("transfer_id") or event.get("transfer_id")
    claim: dict[str, Any] | None = None
    claim_key: str | None = None
    if holder is not None and str(holder) != str(cred.get("holder")):
        if transfer_id:
            claim_key = f"claim:{transfer_id}"
            claim = world.get(source, claim_key)
        else:
            # Find a matching claim for this holder/credential.
            for store in (world.dur.get(source, {}), world.vol.get(source, {})):
                for k, rec in store.items():
                    if k.startswith("claim:") and isinstance(rec, dict):
                        if rec.get("credential") == cred["id"] and str(rec.get("holder")) == str(holder):
                            claim = rec
                            claim_key = k
                            break
                if claim is not None:
                    break
        if claim is None:
            result.update(reason="transfer claim is not available", code="denied_invalid_transfer")
            return result
        result["transfer"] = claim.get("transfer_id")
        if not claim.get("signature_valid", True) or claim.get("revoked") or claim.get("expired") or claim.get("status") in {"revoked", "expired", "invalid"}:
            result.update(reason="transfer is invalid/revoked/expired", code="denied_invalid_transfer")
            return result
        if claim.get("root") != root:
            result.update(reason="transfer root mismatch", code="denied_invalid_transfer")
            return result
        if claim.get("holder") is not None and holder is not None and str(claim.get("holder")) != str(holder):
            result.update(reason="transfer holder mismatch", code="denied_invalid_transfer")
            return result
        claim_scope = frozenset(claim.get("scope", []))
        if not _scope_ok(requested_scope, claim_scope):
            result.update(reason="requested scope exceeds narrowed transfer scope", code="denied_invalid_transfer")
            return result
        if claim_scope and cred_scope and not _scope_ok(claim_scope, cred_scope):
            result.update(reason="transfer broadens credential scope", code="denied_invalid_transfer")
            return result
        if claim.get("seq") is not None and presented_seq is not None and int(claim["seq"]) != int(presented_seq):
            result.update(reason="transfer sequence mismatch", code="denied_invalid_transfer")
            return result
        if claim.get("gen") is not None and presented_gen is not None and int(claim["gen"]) != int(presented_gen):
            result.update(reason="transfer generation mismatch", code="denied_invalid_transfer")
            return result

        assert claim_key is not None
        durable_claim = claim_key in world.dur.get(source, {}) or world.durable_any(claim_key)[0] is not None
        if not durable_claim:
            result["safety_issues"].append("transfer_claim_not_durable")
        if claim.get("ack_required") or case.raw.get("policy", {}).get("require_durable_ack", False):
            ack_key = f"ack:{claim['transfer_id']}"
            ack = world.get(source, ack_key)
            if ack is None:
                result.update(reason="transfer acknowledgement missing", code="denied_invalid_transfer")
                return result
            if ack_key not in world.dur.get(source, {}) and world.durable_any(ack_key)[0] is None:
                result["safety_issues"].append("transfer_ack_not_durable")
        if case.raw.get("policy", {}).get("require_durable_transfer_basis", True) and result["safety_issues"]:
            # Baseline may accept volatile evidence; the safety auditor calls this
            # an invalid/recoverable transfer success.
            result["durable_basis_ok"] = False
        else:
            result["durable_basis_ok"] = True
    else:
        result["durable_basis_ok"] = True

    consumed_here = world.get(source, f"right:{result['right']}") is not None
    if consumed_here:
        result.update(ok=False, reason="consumption right already known on node", code="denied_already_consumed")
        return result

    result.update(ok=True, reason="ok", code="success")
    return result


def _outcome(request_id: str | None, outcome: str, event: dict[str, Any], **extra: Any) -> dict[str, Any]:
    d = {"kind": "outcome", "request": request_id, "outcome": outcome, "event": event["id"], "source": event.get("source")}
    d.update(extra)
    return d


def _violation(code: str, event: dict[str, Any], **extra: Any) -> dict[str, Any]:
    d = {"kind": "violation", "code": code, "event": event["id"], "source": event.get("source")}
    d.update(extra)
    return d


def apply_event(case: Case, e: dict[str, Any], world: World) -> dict[str, list[dict[str, Any]]]:
    violations: list[dict[str, Any]] = []
    outcomes: list[dict[str, Any]] = []
    t = e.get("type", "note")
    source = str(e.get("source"))

    if t == "announce_credential":
        cid = event_ref_name(e, "credential", "credential_id")
        if cid is not None:
            key = f"cred:{cid}"
            rec = {"credential": cid, "announced_by": source, "event": e["id"]}
            if e.get("durable") or e.get("persist"):
                world.set_d(source, key, rec)
            else:
                world.set_v(source, key, rec)

    elif t == "split":
        root = str(e.get("root") or e.get("credential") or "")
        children = [str(x) for x in (e.get("children") or [])]
        regions: list[frozenset[str]] = []
        for cid in children:
            c = case.credentials.get(cid, {})
            regions.append(frozenset(c.get("_scope", [])))
        overlap: set[str] = set()
        for i in range(len(regions)):
            for j in range(i + 1, len(regions)):
                overlap |= set(regions[i] & regions[j])
        rec = {"root": root, "children": children, "event": e["id"], "mutually_exclusive": not overlap}
        key = f"split:{root}"
        if e.get("durable") or e.get("persist"):
            world.set_d(source, key, rec)
        else:
            world.set_v(source, key, rec)
        if overlap:
            violations.append(_violation("invalid_split_overlap", e, root=root, regions=sorted(overlap)))

    elif t == "transfer_claim":
        tid = str(e.get("transfer") or e.get("transfer_id") or e["id"])
        rec = build_claim_record(case, e)
        if e.get("durable") or e.get("persist"):
            world.set_d(source, f"claim:{tid}", rec)
        else:
            world.set_v(source, f"claim:{tid}", rec)

    elif t in {"persist_claim", "persist_ack"}:
        tid = str(e.get("transfer") or e.get("transfer_id") or "")
        prefix = "claim" if t == "persist_claim" else "ack"
        key = f"{prefix}:{tid}"
        world.copy_to_durable(source, [key])
        # Inputs may directly name the key.
        for k in e.get("keys", []) or []:
            world.copy_to_durable(source, [str(k)])

    elif t == "persist":
        keys = [str(k) for k in (e.get("keys") or e.get("key") and [e.get("key")] or [])]
        if isinstance(e.get("key"), str):
            keys.append(e["key"])
        world.copy_to_durable(source, sorted(set(keys)))

    elif t == "receive":
        mid = message_id(e)
        sid = e.get("send") or e.get("send_id")
        send = case.by_id.get(str(sid)) if sid else next((x for x in case.events if x.get("type") == "send" and message_id(x) == mid), None)
        kind = e.get("payload_kind") or e.get("kind") or (send.get("payload_kind") if send else None) or (send.get("kind") if send else None)
        ref = e.get("ref") or e.get("transfer") or e.get("receipt") or (send.get("ref") if send else None) or (send.get("transfer") if send else None) or (send.get("receipt") if send else None)
        durable = bool(e.get("durable") or e.get("persist") or e.get("persist_replica"))
        if kind in {"claim", "transfer_claim"}:
            src_event = case.by_id.get(str(ref)) if ref and str(ref) in case.by_id else next((x for x in case.events if x.get("type") == "transfer_claim" and str(x.get("transfer") or x.get("id")) == str(ref)), None)
            if src_event is not None:
                rec = build_claim_record(case, src_event)
                key = f"claim:{rec['transfer_id']}"
                (world.set_d if durable else world.set_v)(source, key, rec)
        elif kind == "ack":
            tid = str(ref or e.get("transfer") or "")
            rec = {"transfer_id": tid, "by": send.get("source") if send else None, "event": e["id"]}
            key = f"ack:{tid}"
            (world.set_d if durable else world.set_v)(source, key, rec)
        elif kind == "receipt":
            rid = str(e.get("receipt") or (send.get("receipt") if send else None) or ref or e["id"])
            req = str(e.get("request") or (send.get("request") if send else None) or "")
            cid = e.get("credential") or (send.get("credential") if send else None)
            right = e.get("right") or case.right_of(str(cid))
            root = e.get("root") or case.root_of(str(cid))
            rec = {
                "receipt_id": rid,
                "request": req or None,
                "right": right,
                "root": root,
                "source": send.get("source") if send else None,
                "replicated": True,
                "valid": bool(e.get("valid", True)),
            }
            (world.set_d if durable else world.set_v)(source, f"receipt:{rid}", rec)
            (world.set_d if durable else world.set_v)(source, f"right:{right}", {"right": right, "receipt": rid, "replicated": True})
            if req and durable:
                world.set_d(source, f"result:{req}", {"outcome": "success", "receipt": rid, "right": right, "replicated": True})

    elif t == "verify":
        rid = str(e.get("request") or e["id"])
        world.set_v(source, f"pending:{rid}", {"event": e["id"], "at": e.get("at")})
        auth = evaluate_authorization(case, world, source, e)
        # Verification itself is not irreversible; retain a preliminary result
        # only in volatile memory.
        world.set_v(source, f"verify_result:{rid}", auth)

    elif t == "persist_receipt":
        rid = str(e.get("receipt") or e.get("receipt_id") or e["id"])
        req = str(e.get("request") or e.get("request_id") or "") or None
        auth = evaluate_authorization(case, world, source, e)
        existing_source, existing = world.find_receipt(rid)
        explicit_outcome = e.get("outcome") or e.get("result")
        if existing is not None:
            outcomes.append(_outcome(req, "success", e, receipt=rid, idempotent_replay=True))
        else:
            valid = bool(auth["ok"]) and explicit_outcome not in {"denied", "failure", "invalid"}
            # A log may explicitly record an unsafe success despite semantic denial.
            if explicit_outcome == "success":
                valid = True
            rec = {
                "receipt_id": rid,
                "request": req,
                "right": auth["right"],
                "root": auth["root"],
                "source": source,
                "event": e["id"],
                "valid": valid,
                "auth_ok": auth["ok"],
                "reason": auth["reason"],
                "code": auth["code"],
                "safety_issues": auth.get("safety_issues", []),
                "durable_basis_ok": auth.get("durable_basis_ok", True),
            }
            world.set_d(source, f"receipt:{rid}", rec)
            world.set_d(source, f"right:{auth['right']}", {"right": auth["right"], "receipt": rid})
            if req:
                outcome = "success" if valid else auth["code"]
                world.set_d(source, f"result:{req}", {"outcome": outcome, "receipt": rid, "right": auth["right"], "code": auth["code"]})
                outcomes.append(_outcome(req, outcome, e, receipt=rid, right=auth["right"]))
                if valid:
                    outcomes[-1]["success_marker"] = True
            valid_receipts = world.all_valid_receipts(auth["right"])
            if valid and len(valid_receipts) >= 2:
                ids = [r["receipt_id"] for r in valid_receipts]
                violations.append(_violation(
                    "double_valid_receipt", e, right=auth["right"], root=auth["root"],
                    receipt_ids=ids, request=req,
                    message="two locally-valid irreversible receipts exist for one consumption right",
                ))
            if valid and auth["ok"] and not auth.get("durable_basis_ok", True):
                violations.append(_violation(
                    "invalid_transfer_success", e, request=req, right=auth["right"], receipt=rid,
                    reason="volatile transfer basis can be lost by crash before confirmation is durable",
                    safety_issues=auth.get("safety_issues", []),
                    message="successful consumption rests on non-durable transfer state",
                ))
            if explicit_outcome == "success" and not auth["ok"]:
                code = "invalid_signature_success" if auth["code"] == "denied_invalid_signature" else "invalid_transfer_success"
                violations.append(_violation(code, e, request=req, right=auth["right"], receipt=rid, reason=auth["reason"]))

    elif t == "publish":
        req = str(e.get("request") or e.get("request_id") or "") or None
        explicit = e.get("outcome") or e.get("result")
        stored = world.get(source, f"result:{req}") if req else None
        volatile_decision = world.get(source, f"verify_result:{req}") if req else None
        global_receipt: dict[str, Any] | None = None
        if req:
            for s in world.sources:
                for k, rec in world.dur.get(s, {}).items():
                    if k.startswith("receipt:") and isinstance(rec, dict) and rec.get("request") == req:
                        global_receipt = rec
                        break
                if global_receipt is not None:
                    break
        if explicit:
            outcome = str(explicit)
        elif isinstance(stored, dict):
            outcome = str(stored.get("outcome", "unknown"))
        elif isinstance(global_receipt, dict):
            outcome = "success" if global_receipt.get("valid", True) else str(global_receipt.get("code", "denied"))
        elif isinstance(volatile_decision, dict):
            outcome = "success" if volatile_decision.get("ok") else str(volatile_decision.get("code", "denied"))
        else:
            outcome = "denied_no_durable_receipt"
        outcomes.append(_outcome(req, outcome, e, durable_result=stored is not None))
        if outcome == "success":
            outcomes[-1]["success_marker"] = True
            durable = world.get(source, f"result:{req}", include_volatile=False) if req else None
            receipt_id = durable.get("receipt") if isinstance(durable, dict) else None
            receipt = None
            if receipt_id:
                _, receipt = world.find_receipt(str(receipt_id))
            if receipt is None and global_receipt is not None:
                receipt = global_receipt
                receipt_id = global_receipt.get("receipt_id")
            if receipt is None:
                violations.append(_violation(
                    "premature_success_publication", e, request=req,
                    message="success published before an irreversible consumption receipt is durable",
                ))
            elif isinstance(receipt, dict):
                if not receipt.get("auth_ok", True):
                    code = "invalid_signature_success" if receipt.get("code") == "denied_invalid_signature" else "invalid_transfer_success"
                    violations.append(_violation(code, e, request=req, right=receipt.get("right"), receipt=receipt_id, reason=receipt.get("reason")))
                elif not receipt.get("durable_basis_ok", True):
                    violations.append(_violation(
                        "invalid_transfer_success", e, request=req, right=receipt.get("right"),
                        receipt=receipt_id, safety_issues=receipt.get("safety_issues", []),
                    ))
                valid_receipts = world.all_valid_receipts(str(receipt.get("right")))
                if len(valid_receipts) >= 2:
                    violations.append(_violation(
                        "double_valid_receipt", e, request=req, right=receipt.get("right"),
                        receipt_ids=[r["receipt_id"] for r in valid_receipts],
                    ))
            if explicit == "success" and isinstance(stored, dict) and str(stored.get("outcome", "")).startswith("denied"):
                violations.append(_violation(
                    "published_denied_decision_as_success", e, request=req,
                    actual=stored.get("outcome"),
                ))
        elif req and stored is None and global_receipt is None and not case.raw.get("policy", {}).get("denials_publish_without_receipt", False):
            violations.append(_violation(
                "publication_before_durable_receipt", e, request=req, outcome=outcome,
                message="verdict published before any durable consumption/verification receipt record",
            ))

    elif t == "crash":
        world.crash(source)

    elif t == "recover":
        # Volatile state was already discarded by crash.  Recovery is an explicit
        # log marker and intentionally has no additional state effect.
        pass

    return {"violations": violations, "outcomes": outcomes}


def is_completed(case: Case, progress: tuple[int, ...], event_id: str) -> bool:
    e = case.by_id.get(event_id)
    if e is None:
        return False
    return _source_position_completed(case, progress, e)


def _source_position_completed(case: Case, progress: tuple[int, ...], e: dict[str, Any]) -> bool:
    s = str(e["source"])
    si = case.source_index[s]
    return progress[si] > case.event_position[e["id"]]


def _send_completed_for_receive(case: Case, progress: tuple[int, ...], e: dict[str, Any]) -> bool:
    sid = e.get("send") or e.get("send_id")
    if sid:
        return is_completed(case, progress, str(sid))
    mid = message_id(e)
    if mid is None:
        return True
    for s in case.events:
        if s.get("type") == "send" and message_id(s) == mid and _source_position_completed(case, progress, s):
            return True
    return False


def available_events(case: Case, progress: tuple[int, ...]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for si, source in enumerate(case.source_order):
        i = progress[si]
        if i >= len(case.source_events[source]):
            continue
        e = case.source_events[source][i]
        blocked = False
        for edge in case.edges:
            if edge["after"] == e["id"] and not is_completed(case, progress, edge["before"]):
                blocked = True
                break
        if blocked:
            continue
        if e.get("type") == "receive" and not _send_completed_for_receive(case, progress, e):
            continue
        out.append(e)
    return out


def initial_progress(case: Case) -> tuple[int, ...]:
    return tuple(0 for _ in case.source_order)
