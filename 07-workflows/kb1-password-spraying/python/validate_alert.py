from ipaddress import ip_address

def main(trigger):
    if not isinstance(trigger, dict) or not isinstance(trigger.get("result"), dict):
        raise ValueError("Splunk payload requires object result")
    alert = trigger["result"]
    for key in ("alert_id", "detection_id", "rule_name", "severity", "src_ip", "host"):
        if not isinstance(alert.get(key), str) or not alert[key].strip():
            raise ValueError("Missing or invalid alert field: " + key)
    if alert["detection_id"] != "LAB-T1110.003":
        raise ValueError("Unsupported detection_id; expected LAB-T1110.003")
    try:
        ip_address(alert["src_ip"].strip())
    except ValueError:
        raise ValueError("Invalid src_ip") from None
    if alert["severity"].strip().lower() not in ("unknown", "informational", "low", "medium", "high", "critical", "fatal", "other"):
        raise ValueError("Unsupported severity")
    return alert
