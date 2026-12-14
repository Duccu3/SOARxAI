from datetime import datetime, timezone
from tracecat_registry.core.cases import get_case, update_case


async def main(plan, result, context):
    request_id = plan["request_id"]
    case_id = plan["case_id"]
    record = {
        "mode": "automatic", "source_ip": plan["source_ip"], "action": plan["action"],
        "firewall": plan["firewall"], "destination": plan["destination"], "table": plan["table"],
        "status": result["status"], "verified": result["verified"],
        "verification": result.get("outcome"), "execution_id": context["execution_id"],
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "synthetic_lab_test": plan["synthetic_lab_test"],
    }

    def pending(reason):
        return {"status": "CASE_UPDATE_PENDING", "firewall_status": result["status"],
                "request_id": request_id, "case_id": case_id, "reason_code": reason}

    try:
        case = await get_case(case_id=case_id)
        if not isinstance(case, dict) or case.get("id") != case_id or not isinstance(case.get("payload"), dict):
            return pending("case_unreadable")
        payload = dict(case["payload"])
        existing = payload.get("kb3_responses", {})
        if not isinstance(existing, dict):
            return pending("case_response_field_invalid")
        if request_id in existing:
            saved = existing[request_id]
            if isinstance(saved, dict) and all(saved.get(k) == record[k] for k in record if k != "executed_at"):
                return {"status": "CASE_ALREADY_UPDATED", "firewall_status": result["status"], "request_id": request_id}
            return pending("case_response_conflict")
        payload["kb3_responses"] = {**existing, request_id: record}
        await update_case(case_id=case_id, payload=payload)
        saved = await get_case(case_id=case_id)
        if not isinstance(saved, dict) or saved.get("id") != case_id or saved.get("payload") != payload:
            return pending("case_update_readback_unverified")
    except Exception:
        return pending("case_update_failed")
    return {"status": "CASE_UPDATED", "firewall_status": result["status"], "request_id": request_id}
