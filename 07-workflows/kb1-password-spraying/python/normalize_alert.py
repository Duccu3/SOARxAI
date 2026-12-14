import json
import re
from decimal import Decimal, InvalidOperation

def main(alert, splunk):
    def users(value):
        if value is None or value == "":
            return []
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except (ValueError, TypeError):
                parsed = None
            if isinstance(parsed, list):
                value = parsed
            elif value.lstrip().startswith(("[", "{")):
                raise ValueError("Invalid multivalue encoding")
            else:
                value = re.split(r"[,;\n]", value)
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise ValueError("Multivalue accounts must be strings")
        return list(dict.fromkeys(item.strip() for item in value if item.strip()))

    def count(key):
        value = alert.get(key)
        if value is None or isinstance(value, str) and not value.strip():
            return None
        if type(value) not in (int, float, str):
            raise ValueError(key + " must be a non-negative integer")
        try:
            number = Decimal(str(value).strip())
        except InvalidOperation:
            raise ValueError(key + " must be a non-negative integer") from None
        if not number.is_finite() or number < 0 or number != number.to_integral_value():
            raise ValueError(key + " must be a non-negative integer")
        if number.adjusted() > 100:
            raise ValueError(key + " exceeds supported magnitude")
        return int(number)

    normalized = {
        "schema_version": "1.0",
        "alert_id": alert["alert_id"],
        "detection_id": "LAB-T1110.003",
        "rule_name": alert["rule_name"],
        "severity": alert["severity"].strip().lower(),
        "event_time": alert.get("event_time", alert.get("_time")),
        "src_ip": alert["src_ip"],
        "host": alert["host"],
        "mitre_technique": "T1110.003",
        "failure_count": count("failure_count"),
        "success_count": count("success_count"),
        "unique_users": count("unique_users"),
        "attempted_users": users(alert.get("attempted_users")),
        "succeeded_users": users(alert.get("succeeded_users")),
    }
    for key in ("sid", "search_name", "results_link"):
        value = alert.get(key)
        if not isinstance(value, str) or not value.strip():
            value = splunk.get(key) if isinstance(splunk, dict) else None
        normalized[key] = value if isinstance(value, str) and value.strip() else None
    return normalized
