from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid5, NAMESPACE_URL
import hashlib
import json
import math

# Draft configuration. Set only through an authorized workflow change.
NORMAL_ENABLED = False
LAB_ENABLED = False
PREVIEW_ONLY = True
SCHEDULE_SOURCE_VERIFIED = False
SCHEDULE_TRIGGER_TYPE = None
LAB_CASE_ID = None
LAB_FIXTURE_SHA256 = None
LAB_EXPIRES_AT = None
NORMAL_ATTESTATIONS = {}
FIREWALL = "192.168.1.146"
DESTINATION = "172.16.2.13"
TABLE = "SOAR_BLOCK_SRC"
IP = "192.168.1.120"
PAGE_SIZE = 10

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
        separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()

def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return result if result.tzinfo else None
    except ValueError:
        return None

def excluded(reason, **extra):
    return {"mode": "automatic", "status": "REJECTED", "reason_code": reason,
            "execution_enabled": False, **extra}

def config():
    return {"normal_enabled": NORMAL_ENABLED, "lab_enabled": LAB_ENABLED,
            "preview_only": PREVIEW_ONLY, "source_verified": SCHEDULE_SOURCE_VERIFIED,
            "schedule_type": SCHEDULE_TRIGGER_TYPE, "lab_id": LAB_CASE_ID,
            "lab_sha": LAB_FIXTURE_SHA256, "lab_expires": LAB_EXPIRES_AT,
            "normal_attestations": NORMAL_ATTESTATIONS}

def prepare(context, cfg, now):
    source = context.get("trigger_type")
    status = {"mode": "automatic", "execution_enabled": False, "search_allowed": False,
              "trigger_type_observed": source, "dispatch_type_observed": context.get("dispatch_type")}
    if not cfg["normal_enabled"] and not cfg["lab_enabled"]:
        return dict(status, status="AUTO_DISABLED", reason_code="both_auto_policies_disabled")
    if cfg["normal_enabled"] and cfg["lab_enabled"]:
        return dict(status, status="REJECTED", reason_code="select_one_auto_policy")
    if not cfg["schedule_type"] or source != cfg["schedule_type"] or not context.get("execution_id"):
        return dict(status, status="REJECTED", reason_code="schedule_source_unverified")
    if not cfg["preview_only"] and not cfg["source_verified"]:
        return dict(status, status="REJECTED", reason_code="schedule_source_unverified")
    if cfg["lab_enabled"]:
        try:
            UUID(cfg.get("lab_id") or "")
        except (ValueError, TypeError, AttributeError):
            return dict(status, status="REJECTED", reason_code="lab_case_unconfigured")
        expiry = timestamp(cfg.get("lab_expires"))
        if expiry is None or not (now < expiry <= now + timedelta(minutes=10)):
            return dict(status, status="REJECTED", reason_code="lab_window_expired_or_invalid")
        sha = cfg.get("lab_sha")
        if not isinstance(sha, str) or len(sha) != 64:
            return dict(status, status="REJECTED", reason_code="lab_fixture_unconfigured")
    return dict(status, search_allowed=True, status="AUTO_SEARCH",
                since=(now - timedelta(seconds=300)).isoformat())

def pick(scope, response, cfg):
    if not scope.get("search_allowed"):
        return scope
    if not isinstance(response, dict) or not isinstance(response.get("items"), list):
        return excluded("invalid_case_search_response")
    if response.get("has_more") or len(response["items"]) > PAGE_SIZE:
        return excluded("case_search_limit_reached")
    candidates = [c for c in response["items"] if isinstance(c, dict) and
                  (c.get("id") == cfg["lab_id"] if cfg["lab_enabled"]
                   else c.get("id") in cfg["normal_attestations"])]
    if len(candidates) != 1:
        return excluded("no_unique_auto_candidate")
    key = candidates[0]["id"]
    return dict(scope, candidate_id=key)

def projection(payload):
    return {k: payload.get(k) for k in ("synthetic_lab_test", "src_ip", "host", "event_time",
        "alert_id", "detection_id", "analysis_status", "failure_count", "unique_users",
        "ai_analysis", "provenance")}

def tagged_lab(case):
    return any(t == "lab_test" or (isinstance(t, dict) and
        (t.get("ref") == "lab_test" or t.get("name") == "lab_test")) for t in case.get("tags", []))

def evaluate_auto(case, scope, cfg, now, protected, consumed=False):
    if not scope.get("candidate_id"):
        return scope
    if not isinstance(case, dict) or case.get("id") != scope["candidate_id"]:
        return excluded("case_missing_or_unreadable")
    if case.get("status") not in ("new", "in_progress"):
        return excluded("case_status_ineligible")
    p = case.get("payload")
    if not isinstance(p, dict):
        return excluded("structured_evidence_missing")
    if consumed:
        return excluded("automatic_request_already_consumed")
    source = p.get("src_ip")
    if not isinstance(source, str) or not source:
        return excluded("case_source_not_verified")
    if source in protected:
        return excluded("protected_ip")
    if source != IP:
        return excluded("source_outside_allowlist")
    event = timestamp(p.get("event_time"))
    if event is None or not 0 <= (now - event).total_seconds() <= 300:
        return excluded("event_outside_window")
    lab = cfg["lab_enabled"]
    try:
        evidence_digest = digest(projection(p))
    except (TypeError, ValueError):
        return excluded("structured_evidence_invalid")
    if lab:
        expiry = timestamp(cfg.get("lab_expires"))
        if expiry is None or not now < expiry <= now + timedelta(minutes=10):
            return excluded("lab_window_expired_or_invalid")
        if case["id"] != cfg["lab_id"] or not tagged_lab(case) or p.get("synthetic_lab_test") is not True:
            return excluded("case_is_not_pinned_lab_fixture")
        if evidence_digest != cfg["lab_sha"] or p.get("host") != DESTINATION:
            return excluded("lab_fixture_mismatch")
    else:
        if tagged_lab(case) or p.get("synthetic_lab_test") is not None:
            return excluded("synthetic_case_not_allowed")
        attested = cfg["normal_attestations"].get(case["id"]) or {}
        if not attested.get("trusted_source") or attested.get("sha256") != evidence_digest:
            return excluded("case_provenance_unverified")
        if (attested.get("destination") != DESTINATION or attested.get("firewall") != FIREWALL
                or attested.get("table") != TABLE or attested.get("host") != p.get("host")):
            return excluded("case_enforcement_scope_unverified")
        ai = p.get("ai_analysis")
        if p.get("analysis_status") != "completed" or not isinstance(ai, dict):
            return excluded("case_analysis_incomplete")
        confidence = ai.get("confidence")
        if (ai.get("classification") != "true_positive" or type(confidence) not in (float, int)
                or not math.isfinite(confidence) or not 0.90 <= confidence <= 1):
            return excluded("classification_or_confidence_ineligible")
        if any(type(p.get(k)) is not int or p[k] < minimum for k, minimum in
               (("failure_count", 20), ("unique_users", 5))):
            return excluded("event_counts_insufficient")
        actions = ai.get("recommended_actions")
        if (attested.get("approval_policy") != "not_required" or not isinstance(actions, list)
                or any(not isinstance(a, dict) or a.get("requires_approval") is not False for a in actions)):
            return excluded("separate_approval_unresolved")
    return {"mode": "automatic", "status": "AUTO_PREVIEW_ELIGIBLE" if cfg["preview_only"] else "AUTO_ELIGIBLE",
            "case_id": case["id"], "source_ip": source, "action": "block_ip", "firewall": FIREWALL,
            "table": TABLE, "destination": DESTINATION, "reason": "KB3 automatic block",
            "direction": "WAN ingress", "synthetic_lab_test": lab,
            "request_id": str(uuid5(NAMESPACE_URL, "tracecat:kb3:auto:block:" + case["id"])),
            "execution_enabled": False}

PROTECTED = {
    "192.168.1.0", "192.168.1.1", "192.168.1.2", "192.168.1.131",
    "192.168.1.138", "192.168.1.140", "192.168.1.146", "192.168.1.255",
    "172.16.2.0", "172.16.2.1", "172.16.2.13", "172.16.2.255",
    "192.0.2.254", "255.255.255.255",
}
from tracecat_registry.core.table import lookup

async def main(scope, case):
    cfg = config()
    now = datetime.now(timezone.utc)
    result = evaluate_auto(case, scope, cfg, now, PROTECTED)
    if result.get("status") in ("AUTO_ELIGIBLE", "AUTO_PREVIEW_ELIGIBLE"):
        key = "consume:" + result["request_id"]
        if await lookup(table="kb3_response_ledger", column="record_key", value=key):
            return excluded("automatic_request_already_consumed")
    return result
