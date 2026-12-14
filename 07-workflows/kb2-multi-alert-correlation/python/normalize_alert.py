def main(payload=None):
    fields = ["host", "username", "event_time", "parent_process", "command_line"]
    out = {
        "raw_payload": payload, "search_name": None, "event": None,
        "alert_type": None, "status": "malformed", "issues": [],
        "normalized": {key: None for key in fields},
        "source_fields": {}, "event_time_timezone": None
    }
    if not isinstance(payload, dict):
        out["issues"].append("payload must be an object")
        return out
    out["search_name"] = payload.get("search_name")
    out["event"] = payload.get("result")
    schemas = {
        "CMD String Command": {
            "host": ["dest", "host"],
            "username": ["user"],
            "event_time": ["firstTime"],
            "parent_process": ["parent process path", "parent_process_path", "parent process", "parent_process", "parent_process_exec"],
            "command_line": ["process"]
        },
        "Detect Powershell Execution": {
            "host": ["host"], "username": ["User"], "event_time": ["_time"],
            "parent_process": ["ParentImage"], "command_line": ["CommandLine"]
        }
    }
    name = out["search_name"]
    if not isinstance(name, str):
        out["issues"].append("search_name must be a string")
        return out
    if name not in schemas:
        out["status"] = "unsupported"
        out["issues"].append("unsupported search_name")
        return out
    out["alert_type"] = name
    event = out["event"]
    if not isinstance(event, dict):
        out["issues"].append("result must be an object")
        return out
    invalid = False
    for target, candidates in schemas[name].items():
        selected = None
        for key in candidates:
            value = event.get(key)
            if value is None or (isinstance(value, str) and not value.strip()):
                continue
            selected = key
            break
        if selected is None:
            out["issues"].append("missing " + target)
            continue
        value = event[selected]
        out["source_fields"][target] = selected
        valid = isinstance(value, str)
        if target == "event_time":
            valid = valid or (isinstance(value, (int, float)) and not isinstance(value, bool))
        if not valid:
            invalid = True
            out["issues"].append("invalid type for " + target + "; original retained in raw_payload")
            continue
        out["normalized"][target] = value.strip() if isinstance(value, str) else value
    out["status"] = "malformed" if invalid else ("partial" if out["issues"] else "normalized")
    return out
