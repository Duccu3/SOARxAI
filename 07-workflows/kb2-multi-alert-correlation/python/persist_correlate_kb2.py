from tracecat_registry.core.table import lookup, insert_row, search_rows, update_row, get_table_metadata
from datetime import datetime, timezone
import hashlib

async def ensure_candidate(cmd, ps, match):
    key = hashlib.sha256(("kb2:v1:" + cmd["fingerprint"] + ":" + ps["fingerprint"]).encode()).hexdigest()
    record_key = "candidate:" + key
    evidence = {"host": cmd["canonical_host"], "account": cmd["canonical_user"],
                "timeline": [{"source_rule": v["source_rule"], "event_time_utc": v["event_time"],
                              "fingerprint": v["fingerprint"], "source_execution_ref": v["source_execution_ref"],
                              "splunk": v.get("source_metadata", {}).get("original_envelope", {})}
                             for v in (cmd, ps)],
                "cmd_process_facts": cmd["process_evidence"], "powershell_process_facts": ps["process_evidence"],
                "powershell_parent_facts": ps["parent_evidence"], "correlation": match,
                "analyst_review_required": True, "credential_dumping_confirmed": False}
    row = {"record_key": record_key, "record_type": "candidate", "correlation_key": key,
           "state": "pending", "event_fingerprints": [cmd["fingerprint"], ps["fingerprint"]],
           "evidence": evidence, "analysis": None, "owner_execution": None,
           "first_seen_at": datetime.now(timezone.utc).isoformat(), "case_key": "TEST-KB2-GEMINI-" + key,
           "case_id": None, "last_error": None}
    created = False
    try:
        await insert_row(table="kb2_correlations_test_gemini", row_data=row, upsert=False)
        created = True
    except Exception:
        existing = await lookup(table="kb2_correlations_test_gemini", column="record_key", value=record_key)
        if not existing or existing.get("record_type") != "candidate" or existing.get("event_fingerprints") != row["event_fingerprints"]:
            raise
    stored = await lookup(table="kb2_correlations_test_gemini", column="record_key", value=record_key)
    if not stored:
        raise RuntimeError("Correlation candidate is not readable after persistence")
    if created:
        await update_row(table="kb2_correlations_test_gemini", row_id=stored["id"], row_data={"state": "ready_for_analysis"})
        stored["state"] = "ready_for_analysis"
    return {"correlation_key": key, "case_key": stored["case_key"],
            "state": stored["state"], "record_key": record_key}

async def main(prepared, window_minutes=90, storage_enabled=False, ledger_enabled=False):
    # This draft retains synthetic test storage. Fail closed before reads or writes.
    if storage_enabled is not True:
        return {"status": "blocked_storage_isolation",
                "reason": "Real Saved Alert storage must be isolated from kb2_events_test",
                "matches": [], "times": prepared.get("times"),
                "storage_accessed": False}
    if not prepared.get("eligible"):
        return {"status": "not_stored", "reason": prepared.get("reason"), "times": prepared.get("times")}
    for name, expected_id, key in [["kb2_events_test_gemini","a87c458b-91ce-49f5-95d5-7aa38b469109","fingerprint"],["kb2_correlations_test_gemini","18de197f-c470-4604-80d2-3c946b8d42cf","record_key"]]:
        meta = await get_table_metadata(name=name)
        if (not isinstance(meta, dict) or str(meta.get("id")) != expected_id
                or not any(c.get("name") == key and c.get("is_index") is True
                           for c in meta.get("columns", []))):
            raise RuntimeError("Test table binding or unique index could not be verified")
    table = "kb2_events_test_gemini"
    row = prepared["row"]
    existing = await lookup(table=table, column="fingerprint", value=row["fingerprint"])
    duplicate = bool(existing)
    if not existing:
        try:
            await insert_row(table=table, row_data=row, upsert=False)
        except Exception:
            # A unique-key race is recoverable only if the exact event is now present.
            existing = await lookup(table=table, column="fingerprint", value=row["fingerprint"])
            if not existing:
                raise
            duplicate = True
    current = await lookup(table=table, column="fingerprint", value=row["fingerprint"])
    if not current:
        raise RuntimeError("Persisted event cannot be read")
    new_metadata = row.get("source_metadata") or {}
    old_metadata = current.get("source_metadata") or {}
    envelope = new_metadata.get("original_envelope") or {}
    if duplicate and envelope.get("sid"):
        history = list(old_metadata.get("delivery_history") or [])
        original = old_metadata.get("original_envelope") or {}
        if envelope != original and envelope not in history:
            history.append(envelope)
            metadata = dict(old_metadata)
            metadata["delivery_history"] = history[-32:]
            await update_row(table=table, row_id=current["id"], row_data={"source_metadata": metadata})

    matches = []
    reviews = []
    candidates = []
    cursor = None
    for page_number in range(100):
        page = await search_rows(table=table, limit=100, paginate=True, cursor=cursor)
        for other in page["items"]:
            if other["fingerprint"] == row["fingerprint"] or other["source_rule"] == row["source_rule"]:
                continue
            if other.get("canonical_host") != row["canonical_host"] or other.get("canonical_user") != row["canonical_user"]:
                continue
            if not other.get("event_time"):
                continue
            cmd, ps = (row, other) if row["source_rule"] == "CMD String Command" else (other, row)
            dt = (datetime.fromisoformat(ps["event_time"].replace("Z", "+00:00")) - datetime.fromisoformat(cmd["event_time"].replace("Z", "+00:00"))).total_seconds()
            pe, ppe = cmd["process_evidence"], ps["parent_evidence"]
            if not (0 <= dt <= window_minutes * 60):
                continue
            missing = []
            if not pe.get("parent_is_wmiprvse"): missing.append("CMD parent WmiPrvSE evidence")
            if not pe.get("cmd_launches_powershell"): missing.append("CMD launches PowerShell evidence")
            if not ps["process_evidence"].get("powershell_execution"): missing.append("PowerShell executable evidence")
            if not ppe.get("is_cmd"): missing.append("PowerShell parent CMD evidence")
            if not ppe.get("parent_command_digest") or ppe.get("parent_command_digest") != pe.get("command_digest"):
                missing.append("Exact parent command evidence after executable-path and whitespace normalization")
            if missing:
                reviews.append({"cmd_fingerprint":cmd["fingerprint"], "powershell_fingerprint":ps["fingerprint"], "delta_seconds":dt, "missing_evidence":missing})
                continue
            match = {"cmd_fingerprint": cmd["fingerprint"], "powershell_fingerprint": ps["fingerprint"], "delta_seconds": dt, "window_minutes": window_minutes, "basis": "verified_kb2_identity_wmiprvse_cmd_powershell_and_canonical_parent_command", "causation_proven": False}
            matches.append(match)
            if ledger_enabled is True:
                candidates.append(await ensure_candidate(cmd, ps, match))
            # Monotonic marker only; evidence belongs to this run's candidate result.
            await update_row(table=table, row_id=other["id"], row_data={"correlation_state": "candidate"})
        cursor = page.get("next_cursor")
        if not page.get("has_more") or not cursor:
            break
    else:
        raise RuntimeError("Candidate scan exceeded bounded 10000 rows; no complete result")
    if matches:
        await update_row(table=table, row_id=current["id"], row_data={"correlation_state": "candidate", "correlation_evidence": {"matches": matches}})
    if reviews and not matches:
        await update_row(table=table, row_id=current["id"], row_data={"correlation_state": "needs_review", "correlation_evidence": {"reviews": reviews}})
    return {"candidates": candidates, "ledger_status": "enabled" if ledger_enabled else "disabled_pending_resource_approval", "correlation_status": "matched" if matches else ("needs_review" if reviews else "awaiting_counterpart"), "reviews": reviews, "status": "duplicate" if duplicate else "stored", "fingerprint": row["fingerprint"], "matches": matches, "times": prepared["times"], "source_execution_ref": current["source_execution_ref"], "ingested_at": current["ingested_at"]}
