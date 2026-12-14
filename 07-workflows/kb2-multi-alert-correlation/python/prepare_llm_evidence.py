import hashlib
import json
import math
from datetime import datetime, timezone
from tracecat_registry.core.table import lookup, insert_row, update_row

TABLE = "kb2_correlations_test_gemini"
NAMESPACE = "TEST-KB2-GEMINI-"
CLAIM_TYPE = "gemini_rest_claim"

async def get_record(key):
    return await lookup(table=TABLE, column="record_key", value=key)

async def claim(key, kind, candidate, owner, evidence, case_id=None):
    row = {"record_key": key, "record_type": kind,
           "correlation_key": candidate["correlation_key"], "case_key": candidate["case_key"],
           "event_fingerprints": candidate["event_fingerprints"], "owner_execution": owner,
           "first_seen_at": datetime.now(timezone.utc).isoformat(), "state": "reserved",
           "case_id": case_id, "evidence": evidence}
    try:
        await insert_row(table=TABLE, row_data=row, upsert=False)
    except Exception:
        if await get_record(key):
            return None
        raise
    stored = await get_record(key)
    if not stored or any(stored.get(k) != row[k] for k in (
        "record_key", "record_type", "owner_execution", "correlation_key",
        "case_key", "event_fingerprints", "state")):
        raise RuntimeError("Reservation ownership cannot be verified")
    return stored

async def write(record, **fields):
    await update_row(table=TABLE, row_id=record["id"], row_data=fields)

def belongs(record, candidate):
    return bool(record and all(record.get(k) == candidate.get(k) for k in (
        "correlation_key", "case_key", "event_fingerprints")))

def case_matches(case, candidate):
    payload = case.get("payload") if isinstance(case, dict) else None
    return (isinstance(payload, dict) and payload.get("test_namespace") == NAMESPACE
            and payload.get("case_key") == candidate["case_key"]
            and payload.get("kb2_correlation_key") == candidate["correlation_key"]
            and payload.get("event_fingerprints") == candidate["event_fingerprints"])

from tracecat_registry.core.cases import get_case

from uuid import UUID

CASE_STATES = {"unknown", "new", "in_progress", "on_hold", "resolved", "closed", "other"}


def valid_uuid(value):
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


def reservation_key(candidate, predecessor):
    base = "test-kb2-gemini:case:" + candidate["correlation_key"]
    return base + ":after:" + predecessor if predecessor else base


def successor_key(candidate, predecessor):
    return "rest:v2:" + candidate["correlation_key"] + ":after:" + predecessor


def update_key_for(claim_key):
    return "test-kb2-gemini:update:" + claim_key


def marker_for(digest, predecessor):
    return "[TEST KB2 Gemini " + digest + (":after:" + predecessor if predecessor else "") + "]"


def generation_fields(predecessor):
    return {"predecessor_case_id": predecessor} if predecessor else {}


def generation_matches(case, candidate, predecessor):
    payload = case.get("payload") if isinstance(case, dict) else None
    return (isinstance(payload, dict) and payload.get("test_namespace") == NAMESPACE
            and payload.get("case_key") == candidate["case_key"]
            and payload.get("kb2_correlation_key") == candidate["correlation_key"]
            and payload.get("event_fingerprints") == candidate["event_fingerprints"]
            and payload.get("predecessor_case_id") == predecessor)


def analysis_matches(record, candidate, digest, predecessor):
    return (belongs(record, candidate) and record.get("record_type") == CLAIM_TYPE
            and (record.get("evidence") or {}).get("digest") == digest
            and (record.get("evidence") or {}).get("predecessor_case_id") == predecessor)


def case_reservation_matches(record, candidate, predecessor):
    return (belongs(record, candidate) and record.get("record_type") == "test_case_claim"
            and (record.get("evidence") or {}).get("predecessor_case_id") == predecessor)

async def read_generation_case(case_id, candidate, predecessor):
    if not valid_uuid(case_id) or case_id == predecessor:
        return None
    try:
        result = await get_case(case_id=case_id)
    except Exception:
        return None
    if (not generation_matches(result, candidate, predecessor)
            or result.get("id") != case_id or result.get("status") not in CASE_STATES):
        return None
    return result



def has_marker(description, marker):
    if not isinstance(description, str):
        return False
    escaped = "\\[" + marker[1:-1] + "\\]"
    return any(line.strip() in (marker, escaped) for line in description.splitlines())



RECEIPT_FIELD = "kb2_case_update_receipt"


def receipt_identity(candidate, case_id, digest, predecessor, claim_key):
    return {
        "case_id": case_id,
        "correlation_key": candidate["correlation_key"],
        "evidence_digest": digest,
        "predecessor_case_id": predecessor,
        "analysis_claim_key": claim_key,
        "case_reservation_key": reservation_key(candidate, predecessor),
        "update_claim_key": update_key_for(claim_key),
    }


def analysis_sha256(analysis):
    canonical = json.dumps(analysis, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def has_completed_update(case, candidate, active, digest, predecessor):
    payload = case["payload"]
    if RECEIPT_FIELD not in payload:
        return has_marker(case.get("description"), marker_for(digest, predecessor))

    receipt = payload[RECEIPT_FIELD]
    if not isinstance(receipt, dict) or type(receipt.get("version")) is not int:
        return False
    identity = receipt_identity(candidate, case["id"], digest, predecessor, active["record_key"])
    if any(key not in receipt or receipt[key] != value for key, value in identity.items()):
        return False
    if receipt["version"] == 1:
        # Version 5 recorded this hash at update time. Description is editable.
        historical_hash = receipt.get("description_sha256")
        return (isinstance(historical_hash, str) and len(historical_hash) == 64
                and all(c in "0123456789abcdef" for c in historical_hash))
    if receipt["version"] == 2:
        try:
            return receipt.get("analysis_sha256") == analysis_sha256(active["analysis"])
        except (TypeError, ValueError):
            return False
    return False


async def completed_case(candidate, active, digest, predecessor):
    case_id = active.get("case_id")
    reservation = await get_record(reservation_key(candidate, predecessor))
    update = await get_record(update_key_for(active["record_key"]))
    if (not case_reservation_matches(reservation, candidate, predecessor)
            or reservation.get("state") != "case_registered" or reservation.get("case_id") != case_id
            or reservation.get("last_error") or active.get("last_error")
            or not belongs(update, candidate) or update.get("record_type") != "test_case_update_claim"
            or update.get("state") != "case_updated" or update.get("case_id") != case_id
            or not active.get("owner_execution")
            or update.get("owner_execution") != active.get("owner_execution")
            or update.get("last_error")
            or (update.get("evidence") or {}).get("analysis_claim_key") != active["record_key"]
            or (update.get("evidence") or {}).get("predecessor_case_id") != predecessor):
        return None
    case = await read_generation_case(case_id, candidate, predecessor)
    if (not case or case["payload"].get("analysis_status") != "completed"
            or not isinstance(active.get("analysis"), dict)
            or active["analysis"] != case["payload"].get("analysis")
            or not has_completed_update(case, candidate, active, digest, predecessor)):
        return None
    return case


async def choose_generation(candidate, digest, resume, control, trigger_type):
    primary = "rest:v1:" + candidate["correlation_key"] + ":" + digest
    predecessor = None
    visited = set()
    for _ in range(100):
        record = await get_record(primary)
        recovery = await get_record(primary + ":recovery")
        if not record:
            if (recovery or await get_record(update_key_for(primary))
                    or await get_record(reservation_key(candidate, predecessor))
                    or (predecessor is None and candidate.get("case_id"))):
                return None, "generation_ledger_inconsistent"
            if resume:
                return None, "reconciliation_required"
            if predecessor and trigger_type != "webhook":
                return None, "closed_case_replay_requires_webhook"
            return (primary, predecessor, None), None
        if not analysis_matches(record, candidate, digest, predecessor) or record.get("record_key") != primary:
            return None, "generation_ledger_inconsistent"
        if recovery:
            if (record.get("state") != "reconciled_failed"
                    or not analysis_matches(recovery, candidate, digest, predecessor)
                    or recovery.get("record_key") != primary + ":recovery"
                    or record.get("case_id") != recovery.get("case_id")):
                return None, "generation_ledger_inconsistent"
        active = recovery or record
        if active.get("state") != "completed":
            if (not resume or recovery or record.get("state") != "reconciled_failed"
                    or control.get("reconciled_claim_key") != primary):
                return None, "analysis_pending_or_reconciliation_required"
            case_id = record.get("case_id")
            reservation = await get_record(reservation_key(candidate, predecessor))
            case = await read_generation_case(case_id, candidate, predecessor)
            if (not case or case["status"] == "closed"
                    or case["payload"].get("analysis_status") != "not_completed"
                    or RECEIPT_FIELD in case["payload"]
                    or not case_reservation_matches(reservation, candidate, predecessor)
                    or reservation.get("state") != "case_registered"
                    or reservation.get("case_id") != case_id
                    or await get_record(update_key_for(primary))
                    or has_marker(case.get("description"), marker_for(digest, predecessor))):
                return None, "reconciliation_required"
            return (primary + ":recovery", predecessor, case_id), None

        case = await completed_case(candidate, active, digest, predecessor)
        if not case or case["id"] in visited:
            return None, "case_or_completed_ledger_unverified"
        visited.add(case["id"])
        child = successor_key(candidate, case["id"])
        if not await get_record(child):
            if (await get_record(child + ":recovery")
                    or await get_record(reservation_key(candidate, case["id"]))):
                return None, "generation_ledger_inconsistent"
            if case["status"] != "closed":
                return None, "latest_case_not_closed"
            if resume or trigger_type != "webhook":
                return None, "closed_case_replay_requires_webhook"
        predecessor, primary = case["id"], child
    return None, "generation_chain_limit"


def evidence_bundle(candidate):
    e = candidate.get("evidence") or {}
    cmd = e.get("cmd_process_facts") or {}
    ps = e.get("powershell_process_facts") or {}
    parent = e.get("powershell_parent_facts") or {}
    match = e.get("correlation") or {}
    refs = candidate.get("event_fingerprints") or []
    timeline = e.get("timeline") or []
    delta = match.get("delta_seconds")
    facts = {
        "verified_host": e.get("host") == "duccu.hiboxy.com",
        "verified_account": e.get("account") == "HIBOXY\\lmadmin",
        "strict_correlation": (len(refs) == 2 and match.get("cmd_fingerprint") in refs
                               and match.get("powershell_fingerprint") in refs),
        "wmi_parent": cmd.get("parent_is_wmiprvse") is True,
        "cmd_launches_powershell": cmd.get("cmd_launches_powershell") is True,
        "powershell_execution": ps.get("powershell_execution") is True,
        "powershell_parent_cmd": parent.get("is_cmd") is True,
        "exact_parent_command_match": bool(cmd.get("command_digest") and cmd.get("command_digest") == parent.get("parent_command_digest")),
        "downloadstring_observed": ps.get("downloadstring_observed") is True,
        "invoke_mimikatz_observed": ps.get("invoke_mimikatz_observed") is True,
        "within_window": isinstance(delta, (int, float)) and not isinstance(delta, bool) and 0 <= delta <= 5400
    }
    # Only safe facts and event reference identifiers leave this preparation stage.
    return {"host": e.get("host"), "account": e.get("account"), "facts": facts,
            "delta_seconds": delta, "evidence_refs": refs,
            "timeline": [{"source_rule": x.get("source_rule"), "event_time_utc": x.get("event_time_utc"),
                          "fingerprint": x.get("fingerprint"), "source_execution_ref": x.get("source_execution_ref"),
                          "splunk": x.get("splunk") or {}} for x in timeline],
            "evidence_source": "real_splunk_alerts", "credential_dumping_confirmed": False}

async def main(correlation, context, request):
    blocked = {"proceed": False}
    owner = context.get("execution_id")
    if not isinstance(owner, str) or not owner:
        return dict(blocked, reason="missing_execution_context")
    keys = {i["record_key"] for i in correlation.get("candidates", [])
            if isinstance(i, dict) and isinstance(i.get("record_key"), str)}
    control = request.get("kb2_analysis_request") if isinstance(request, dict) else None
    resume = context.get("trigger_type") == "manual" and isinstance(control, dict)
    if resume:
        key = control.get("correlation_key")
        if not isinstance(key, str) or len(key) != 64 or any(c not in "0123456789abcdef" for c in key):
            return dict(blocked, reason="invalid_manual_correlation_key")
        keys = {"candidate:" + key}
    elif correlation.get("status") != "matched":
        return dict(blocked, reason="no_matched_pair")
    if len(keys) != 1:
        return dict(blocked, reason="missing_or_ambiguous_candidate")

    candidate = await get_record(next(iter(keys)))
    if not candidate or candidate.get("record_type") != "candidate" or candidate.get("state") != "ready_for_analysis":
        return dict(blocked, reason="candidate_not_ready")
    refs = candidate.get("event_fingerprints") or []
    if len(refs) != 2 or len(set(refs)) != 2 or any(
        len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp) for fp in refs):
        return dict(blocked, reason="invalid_event_fingerprints")
    key = hashlib.sha256(("kb2:v1:" + refs[0] + ":" + refs[1]).encode()).hexdigest()
    if (candidate.get("correlation_key") != key or candidate.get("record_key") != "candidate:" + key
            or candidate.get("case_key") != NAMESPACE + key):
        return dict(blocked, reason="candidate_key_mismatch")

    bundle = evidence_bundle(candidate)
    facts = bundle["facts"]
    required = ("verified_host", "verified_account", "strict_correlation", "within_window",
                "wmi_parent", "cmd_launches_powershell", "powershell_execution",
                "powershell_parent_cmd", "exact_parent_command_match")
    match = candidate["evidence"]["correlation"]
    timeline = bundle["timeline"]
    if (not all(facts.get(k) is True for k in required) or match.get("causation_proven") is not False
            or match.get("cmd_fingerprint") != refs[0] or match.get("powershell_fingerprint") != refs[1]
            or len(timeline) != 2 or [t.get("fingerprint") for t in timeline] != refs
            or [t.get("source_rule") for t in timeline] != ["CMD String Command", "Detect Powershell Execution"]):
        return dict(blocked, reason="unverified_pair")

    projection = {
        "host": bundle["host"], "user": bundle["account"], "correlation_key": key,
        "delta_seconds": bundle["delta_seconds"], "window_seconds": 5400,
        "causation_proven": False, "digest_match": facts["exact_parent_command_match"],
        "supporting_evidence": refs, "process_facts": facts,
        "missing_evidence": ["Remote origin unverified", "Process GUID/PID lineage unavailable",
                             "Execution and credential-access outcomes unverified"],
    }
    fields = ("source_rule", "event_time_utc", "fingerprint")
    projection["cmd_event"] = {k: timeline[0][k] for k in fields}
    projection["powershell_event"] = {k: timeline[1][k] for k in fields}
    digest = hashlib.sha256(json.dumps(projection, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    selected, reason = await choose_generation(candidate, digest, resume, control, context.get("trigger_type"))
    if not selected:
        return dict(blocked, reason=reason)
    claim_key, predecessor, case_id = selected
    if not await claim(claim_key, CLAIM_TYPE, candidate, owner,
                       {"digest": digest, **generation_fields(predecessor)}, case_id):
        return dict(blocked, reason="analysis_claim_contended")
    return {"proceed": True, "candidate": candidate, "bundle": bundle, "context": projection,
            "claim_key": claim_key, "digest": digest, "owner": owner, "resume": resume,
            "predecessor_case_id": predecessor}
