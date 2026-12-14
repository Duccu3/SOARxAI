from tracecat_registry.core.cases import create_case, get_case, search_cases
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

async def find_existing_case(candidate, known_ids, predecessor=None):
    matches = {}
    for case_id in sorted(set(x for x in known_ids if x)):
        record = await get_case(case_id=case_id)
        if not generation_matches(record, candidate, predecessor) or record.get("id") != case_id:
            return {"status": "blocked", "reason": "stored_case_id_key_mismatch"}
        matches[record["id"]] = record
    lookup_term = ("TEST-KB2-GEN-" + predecessor) if predecessor else candidate["case_key"]
    cursor = None
    for _ in range(20):
        page = await search_cases(search_term=lookup_term, limit=100, paginate=True, cursor=cursor)
        if not isinstance(page, dict) or not isinstance(page.get("items"), list):
            return {"status": "blocked", "reason": "unsupported_case_search_response"}
        for item in page["items"]:
            record = await get_case(case_id=item["id"])
            if isinstance(record, dict) and generation_matches(record, candidate, predecessor):
                matches[record["id"]] = record
        if not page.get("has_more"):
            break
        cursor = page.get("next_cursor")
        if not cursor:
            return {"status": "blocked", "reason": "case_search_incomplete"}
    else:
        return {"status": "blocked", "reason": "case_search_limit_exceeded"}
    if len(matches) > 1:
        return {"status": "blocked", "reason": "multiple_cases_for_correlation_key", "case_ids": sorted(matches)}
    if matches:
        record = next(iter(matches.values()))
        return {"status": "existing", "case": record, "case_id": record["id"]}
    return {"status": "absent", "case_id": None}


async def main(prepared):
    candidate, owner = prepared["candidate"], prepared["owner"]
    key = candidate["correlation_key"]
    predecessor = prepared.get("predecessor_case_id")
    expected_key = generation_claim_key(candidate, prepared["digest"], predecessor, prepared["resume"])
    if prepared["claim_key"] != expected_key or (predecessor and not valid_uuid(predecessor)):
        raise RuntimeError("Invalid analysis generation key")
    analysis = await get_record(prepared["claim_key"])
    if (not analysis_matches(analysis, candidate, prepared["digest"], predecessor) or analysis.get("owner_execution") != owner
            or analysis.get("state") != "reserved" or analysis.get("record_type") != CLAIM_TYPE):
        raise RuntimeError("Analysis reservation does not belong to this execution")

    record_key = reservation_key(candidate, predecessor)
    reservation = await get_record(record_key)
    if reservation and not case_reservation_matches(reservation, candidate, predecessor):
        raise RuntimeError("Case reservation could not be reconciled")
    found = await find_existing_case(candidate, [
        candidate.get("case_id") if not predecessor else None,
        (reservation or {}).get("case_id"), analysis.get("case_id")
    ], predecessor)
    if found["status"] == "blocked":
        raise RuntimeError("Case lookup blocked: " + found["reason"])
    case_id = found.get("case_id")
    if not case_id and (reservation or prepared["resume"]):
        raise RuntimeError("Uncertain Case creation; reconcile before retry")
    if case_id:
        if case_id == predecessor:
            raise RuntimeError("Predecessor Case cannot be reused for a new generation")
        case = found["case"]
        if ((reservation or {}).get("case_id") not in (None, case_id)
                or (analysis.get("case_id") not in (None, case_id))):
            raise RuntimeError("Case identity conflict")
        if case["payload"].get("analysis_status") != "not_completed" or case.get("status") == "closed":
            raise RuntimeError("Case already has a completed analysis")
    if not case_id and predecessor:
        prior = await get_case(case_id=predecessor)
        prior_payload = prior.get("payload") if isinstance(prior, dict) else {}
        if (not isinstance(prior, dict) or not isinstance(prior_payload, dict) or prior.get("id") != predecessor
                or not generation_matches(prior, candidate, prior_payload.get("predecessor_case_id"))
                or prior.get("status") != "closed" or prior_payload.get("analysis_status") != "completed"):
            raise RuntimeError("Predecessor Case is no longer verified closed")
    if not reservation:
        reservation = await claim(record_key, "test_case_claim", candidate, owner,
                                  generation_fields(predecessor), case_id)
        if not reservation:
            raise RuntimeError("Case reservation contended")
    if not case_id:
        description = ("## I. Thông tin cảnh báo\n\nCase thử nghiệm KB2. Correlation key: "
                       + key + "\n\n## V. Kết luận xử lý\n\n"
                       "Phân tích AI chưa hoàn thành. Yêu cầu analyst review.")
        bundle = prepared["bundle"]
        summary_key = "TEST-KB2-GEN-" + predecessor if predecessor else candidate["case_key"]
        case = await create_case(summary=summary_key + " | KB2 correlation",
                                 description=description, status="new",
                                 priority="medium", severity="medium", payload={
             **generation_fields(predecessor),
             "test_namespace": NAMESPACE, "case_key": candidate["case_key"],
             "kb2_correlation_key": key, "event_fingerprints": candidate["event_fingerprints"],
             "host": bundle["host"], "user": bundle["account"], "timeline": bundle["timeline"],
             "delta_seconds": bundle["delta_seconds"], "window_seconds": 5400,
             "supporting_evidence": bundle["facts"], "provenance": bundle["evidence_source"],
             "correlation_result": "matched", "causation_proven": False,
             "analysis_status": "not_completed", "analyst_review_required": True,
        })
        case_id = case.get("id") if isinstance(case, dict) else None
        if not valid_uuid(case_id) or case_id == predecessor or not generation_matches(
            await get_case(case_id=case_id), candidate, predecessor
        ):
            raise RuntimeError("Case creation not verified; reconcile before retry")
    await write(reservation, case_id=case_id, state="case_registered")
    await write(analysis, case_id=case_id, state="ready_for_rest")
    return {"case_id": case_id}
