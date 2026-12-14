def main(plan, verification):
    if plan.get("mode") != "case" or not plan.get("case_id"):
        return {"case_id": None, "kb3_response": None}
    return {
        "case_id": plan["case_id"],
        "request_id": plan.get("request_id"),
        "kb3_response": {
            "action": plan["action"], "source_ip": plan["source_ip"], "destination": plan["destination"],
            "firewall": plan["firewall"], "table": plan["table"], "reason": plan["reason"],
            **verification,
        },
    }
