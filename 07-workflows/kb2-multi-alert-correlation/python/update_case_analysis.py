import hashlib
import json
from tracecat_registry.core.cases import get_case, update_case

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

def generation_claim_key(candidate, digest, predecessor, resume):
    primary = (successor_key(candidate, predecessor) if predecessor
               else "rest:v1:" + candidate["correlation_key"] + ":" + digest)
    return primary + ":recovery" if resume else primary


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


async def main(prepared, case_ref, validated, decision, description):
    candidate, case_id, owner = prepared["candidate"], case_ref["case_id"], prepared["owner"]
    predecessor = prepared.get("predecessor_case_id")
    expected_key = generation_claim_key(candidate, prepared["digest"], predecessor, prepared["resume"])
    if (prepared["claim_key"] != expected_key or not valid_uuid(case_id) or case_id == predecessor
            or (predecessor and not valid_uuid(predecessor))):
        raise RuntimeError("Invalid Case analysis generation key")
    analysis = await get_record(prepared["claim_key"])
    if (not analysis_matches(analysis, candidate, prepared["digest"], predecessor) or analysis.get("owner_execution") != owner
            or analysis.get("case_id") != case_id or analysis.get("state") != "ready_for_rest"
            or analysis.get("record_type") != CLAIM_TYPE):
        raise RuntimeError("Analysis ownership or Case UUID mismatch")
    case = await get_case(case_id=case_id)
    if (not generation_matches(case, candidate, predecessor) or case.get("id") != case_id
            or case.get("status") not in CASE_STATES or case.get("status") == "closed"
            or case["payload"].get("analysis_status") != "not_completed"):
        raise RuntimeError("Case identity mismatch")
    case_registration = await get_record(reservation_key(candidate, predecessor))
    if (not case_reservation_matches(case_registration, candidate, predecessor)
            or case_registration.get("state") != "case_registered"
            or case_registration.get("case_id") != case_id):
        raise RuntimeError("Case registration not verified; retain recoverable title")
    summary = "Suspicious CMD and PowerShell Execution"
    update_key = update_key_for(prepared["claim_key"])
    marker = marker_for(prepared["digest"], predecessor)
    prior = await get_record(update_key)
    legacy_markers = (marker, "\\[" + marker[1:-1] + "\\]")
    if prior or RECEIPT_FIELD in case["payload"] or any(
        line.strip() in legacy_markers for line in (case.get("description") or "").splitlines()
    ):
        raise RuntimeError("Case update already reserved or applied; reconcile before retry")
    reservation = await claim(update_key, "test_case_update_claim", candidate, owner,
                              {"analysis_claim_key": prepared["claim_key"], **generation_fields(predecessor)}, case_id)
    if not reservation:
        raise RuntimeError("Case update reservation contended")
    payload = dict(case["payload"], analysis_status="completed", analysis=validated,
                   decision=decision, analyst_review_required=True,
                   mitre_attack=validated["mitre_techniques"])
    formatted = description.rstrip()
    payload[RECEIPT_FIELD] = {
        **receipt_identity(candidate, case_id, prepared["digest"], predecessor, prepared["claim_key"]),
        "version": 2,
        "analysis_sha256": analysis_sha256(validated),
    }
    await update_case(case_id=case_id, summary=summary, description=formatted, payload=payload,
                      priority=decision["final_priority"], severity=validated["severity"])
    saved = await get_case(case_id=case_id)
    if (not generation_matches(saved, candidate, predecessor) or saved.get("payload") != payload
            or saved.get("description") != formatted
            or saved.get("summary") != summary
            or saved.get("priority") != decision["final_priority"]
            or saved.get("severity") != validated["severity"]):
        raise RuntimeError("Case update not verified; reconcile before retry")
    await write(reservation, state="case_updated")
    await write(analysis, state="completed", analysis=validated)
    return {"case_id": case_id, "analysis_status": "completed", "analysis": validated,
            "decision": decision}
