from ipaddress import IPv4Address
from uuid import UUID

HOST = "192.168.1.146"
TABLE = "SOAR_BLOCK_SRC"
DESTINATION = "172.16.2.13"
ALLOWED = {"192.168.1.120"}
PROTECTED = {
    "192.168.1.0", "192.168.1.1", "192.168.1.2", "192.168.1.131",
    "192.168.1.138", "192.168.1.140", "192.168.1.146", "192.168.1.255",
    "172.16.2.0", "172.16.2.1", "172.16.2.13", "172.16.2.255",
    "192.0.2.254", "255.255.255.255",
}
CASE_STATUSES = {"new", "in_progress", "on_hold"}
# Add mappings only after an authorized inventory and traffic-path review.
VERIFIED_CASE_HOSTS = {}


def route(request):
    mode = request.get("mode")
    action = request.get("action")
    reason = request.get("reason")
    if mode not in ("manual", "case") or action not in ("block_ip", "unblock_ip"):
        return {"valid": False, "status": "REJECTED", "reason_code": "unsupported_mode_or_action"}
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 1000:
        return {"valid": False, "status": "REJECTED", "reason_code": "invalid_reason"}
    r = {"valid": True, "mode": mode, "action": action, "reason": reason.strip(),
         "firewall": HOST, "table": TABLE, "destination": DESTINATION, "direction": "WAN ingress",
         "case_id": None, "source_ip": None}
    if mode == "case":
        try:
            r["case_id"] = str(UUID(request.get("case_id") or ""))
        except (ValueError, AttributeError, TypeError):
            return {"valid": False, "status": "REJECTED", "reason_code": "invalid_case_uuid"}
    else:
        r["source_ip"] = request.get("source_ip")
    return r


def ip_policy(value):
    try:
        ip = str(IPv4Address(value.strip() if isinstance(value, str) else ""))
    except ValueError:
        return None, "invalid_ipv4"
    if ip in PROTECTED:
        return ip, "protected_ip"
    if ip not in ALLOWED:
        return ip, "outside_explicit_lab_allowlist"
    return ip, None


def evaluate(r, case=None, case_hosts=None):
    if not r["valid"]:
        return {**r, "execution_enabled": False}
    result = {**r, "source_ip": None, "status": "REJECTED", "execution_enabled": False}
    if r["mode"] == "case":
        if not isinstance(case, dict) or case.get("id") != r["case_id"]:
            return dict(result, reason_code="case_missing_or_unreadable")
        p = case.get("payload")
        if not isinstance(p, dict) or p.get("analysis_status") != "completed":
            return dict(result, reason_code="case_analysis_incomplete")
        decision = p.get("decision")
        ai = p.get("ai_analysis") or p.get("analysis")
        if not isinstance(ai, dict) or not isinstance(decision, dict):
            return dict(result, reason_code="case_structured_analysis_missing")
        source = p.get("src_ip")
        if not isinstance(source, str) or not source.strip():
            return dict(result, reason_code="case_source_not_verified")
        host = p.get("host")
        if (not isinstance(host, str) or (case_hosts or {}).get(host) != DESTINATION
                or not all(isinstance(p.get(f), str) and p[f] for f in ("alert_id", "event_time"))):
            return dict(result, reason_code="case_enforcement_scope_unverified")
        if case.get("status") not in CASE_STATUSES:
            return dict(result, reason_code="case_status_ineligible")
        result["classification"] = ai.get("classification")
        result["recommendation_count"] = len(ai["recommended_actions"]) if isinstance(ai.get("recommended_actions"), list) else 0
    else:
        source = r["source_ip"]
    ip, error = ip_policy(source)
    if error:
        return dict(result, reason_code=error)
    return dict(result, source_ip=ip, status="POLICY_ELIGIBLE",
                reason_code="response_policy_matched")


def main(request):
    if request.get("mode") == "automatic":
        if any(request.get(field) is not None for field in ("action", "reason", "source_ip", "case_id")):
            return {"valid": False, "mode": "automatic", "status": "REJECTED",
                    "reason_code": "automatic_accepts_mode_only"}
        return {"valid": True, "mode": "automatic"}
    return route(request)
