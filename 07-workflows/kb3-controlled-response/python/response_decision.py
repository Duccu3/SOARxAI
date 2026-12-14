from uuid import NAMESPACE_URL, uuid5


def main(plan, context):
    base = {**plan, "execution_enabled": False}
    if base.get("mode") == "automatic":
        if (base.get("status") == "AUTO_ELIGIBLE" and base.get("action") == "block_ip"
                and context.get("execution_id") and base.get("request_id")):
            return dict(base, status="READY", execution_enabled=True)
        return base
    if base.get("status") != "POLICY_ELIGIBLE":
        return base
    if base.get("mode") != "manual":
        return dict(base, status="REJECTED", reason_code="case_execution_disabled")
    execution_id = context.get("execution_id")
    # Tracecat controls authenticated run access. This filter rejects other trigger origins.
    if context.get("trigger_type") != "manual" or not execution_id:
        return dict(base, status="REJECTED", reason_code="manual_origin_required")
    request_id = str(uuid5(NAMESPACE_URL, "tracecat:kb3:response:" + execution_id))
    return dict(base, request_id=request_id, status="READY", execution_enabled=True)
