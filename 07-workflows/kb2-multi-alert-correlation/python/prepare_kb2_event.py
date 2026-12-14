import re, json, hashlib, math, html
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

def parse_time(value, rule, field):
    result = {"raw_timestamp": value, "utc": None, "status": "ambiguous"}
    if value is None or value == "":
        result["status"] = "missing"
        return result
    try:
        if isinstance(value, bool):
            raise ValueError()
        if isinstance(value, (int, float)):
            if not math.isfinite(value) or abs(value) >= 100000000000:
                return result
            dt = datetime.fromtimestamp(value, timezone.utc)
            mode = "epoch_seconds"
        elif isinstance(value, str):
            text = value.strip()
            if re.fullmatch(r"-?\d{10}(?:\.\d+)?", text):
                dt = datetime.fromtimestamp(float(text), timezone.utc)
                mode = "epoch_seconds"
            else:
                try:
                    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
                except ValueError:
                    result["status"] = "invalid" if re.match(r"^\d{4}-\d{2}-\d{2}", text) else "ambiguous"
                    return result
                if dt.tzinfo is not None:
                    mode = "explicit_offset"
                else:
                    verified = (rule == "CMD String Command" and field in ("firstTime", "lastTime") and re.fullmatch(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", text)) or (rule == "Detect Powershell Execution" and field == "_time" and re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}", text))
                    if not verified:
                        return result
                    dt = dt.replace(tzinfo=ZoneInfo("Asia/Ho_Chi_Minh"))
                    mode = "kb2_local_verified_format"
        else:
            raise ValueError()
        result.update(utc=dt.astimezone(timezone.utc).isoformat(), status=mode)
    except (ValueError, OverflowError, OSError):
        result["status"] = "invalid"
    return result

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()

def find_exec(value):
    if isinstance(value, dict):
        if isinstance(value.get("execution_id"), str):
            return value["execution_id"]
        for v in value.values():
            found = find_exec(v)
            if found:
                return found
    return None

def canonical_command(value):
    if not isinstance(value, str):
        return None
    match = re.match(r'^\s*(?:"([^"]+)"|(\S+))(.*)$', html.unescape(value), re.S)
    if not match:
        return None
    executable = (match.group(1) or match.group(2)).replace("/", "\\").split("\\")[-1].lower()
    if executable not in ("cmd.exe", "powershell.exe"):
        return value
    output, quote, space = [], None, False
    for char in match.group(3):
        if char in ('"', "'"):
            if quote is None: quote = char
            elif quote == char: quote = None
        if char.isspace() and quote is None:
            space = True
        else:
            if space: output.append(" ")
            space = False
            output.append(char)
    return executable + "".join(output).rstrip()

def main(normalized, context):
    event = normalized.get("event")
    rule = normalized.get("alert_type")
    if not isinstance(event, dict) or rule not in ("CMD String Command", "Detect Powershell Execution"):
        return {"eligible": False, "reason": "unsupported_or_malformed"}
    raw = normalized.get("raw_payload")
    if not isinstance(raw, dict) or raw.get("app") != "search" or raw.get("owner") != "duccu":
        return {"eligible": False, "reason": "unsupported_app_or_owner", "times": {}}
    sid = raw.get("sid")
    if not isinstance(sid, str) or not re.fullmatch(r"scheduler__duccu__search__[A-Za-z0-9]+_at_\d+_\d+", sid):
        return {"eligible": False, "reason": "missing_or_invalid_splunk_sid", "times": {}}
    link = raw.get("results_link")
    if link is not None:
        if not isinstance(link, str):
            return {"eligible": False, "reason": "invalid_results_link", "times": {}}
        try:
            parsed = urlparse(link)
            valid_link = (parsed.scheme == "https" and parsed.hostname == "kali"
                          and parsed.port == 8000 and parsed.path == "/app/search/@go"
                          and not parsed.username and not parsed.password
                          and parse_qs(parsed.query).get("sid") == [sid])
        except ValueError:
            valid_link = False
        if not valid_link:
            return {"eligible": False, "reason": "results_link_sid_or_origin_mismatch", "times": {}}

    n = normalized["normalized"]
    field = "firstTime" if rule == "CMD String Command" else "_time"
    times = {field: parse_time(event.get(field), rule, field)}
    if rule == "CMD String Command":
        times["lastTime"] = parse_time(event.get("lastTime"), rule, "lastTime")
    t = times[field]
    host = {"DUCCU": "duccu.hiboxy.com", "DUCCU.hiboxy.com": "duccu.hiboxy.com"}.get(n.get("host"))
    user = {"lmadmin": "HIBOXY\\lmadmin", "HIBOXY\\lmadmin": "HIBOXY\\lmadmin"}.get(n.get("username")) if host else None
    cmd = n.get("command_line") or ""
    parent = n.get("parent_process") or ""
    if not isinstance(cmd, str) or not isinstance(parent, str):
        return {"eligible": False, "reason": "invalid_process"}
    exec_ref = context.get("execution_id")
    if not exec_ref:
        return {"eligible": False, "reason": "missing_execution_context", "execution_context": context.get("execution_id"), "times": times}
    # Store only classifications and deterministic evidence digests, never raw command arguments.
    cmd_launch = bool(re.match(r'(?i)^\s*"?(?:[a-z]:\\[^"]*\\)?cmd(?:\.exe)?"?\s', cmd) and re.search(r'(?i)(?:^|[\s\\"])powershell(?:\.exe)?(?:\s|$|")', cmd))
    ps = bool(re.match(r'(?i)^\s*"?(?:[a-z]:\\[^"]*\\)?powershell(?:\.exe)?"?(?:\s|$)', cmd))
    parent_cmd = parent.replace("/", "\\").split("\\")[-1].lower() == "cmd.exe"
    evidence = {"cmd_launches_powershell": cmd_launch, "powershell_execution": ps, "command_digest": digest(canonical_command(cmd)), "parent_is_wmiprvse": parent.replace("/", "\\").split("\\")[-1].lower() == "wmiprvse.exe", "downloadstring_observed": "downloadstring" in cmd.lower(), "invoke_mimikatz_observed": "invoke-mimikatz" in cmd.lower()}
    parent_evidence = {"is_cmd": parent_cmd, "parent_command_digest": digest(canonical_command(event.get("ParentCommandLine"))) if isinstance(event.get("ParentCommandLine"), str) else None}
    fp = digest({"v": 2, "rule": rule, "host": n.get("host"), "user": n.get("username"), "time": t["utc"] or t["raw_timestamp"], "lastTime": event.get("lastTime"), "process": cmd, "parent": parent, "image": event.get("Image"), "parent_command": event.get("ParentCommandLine")})
    required = ("host", "username", "command_line", "parent_process")
    missing = [k for k in required if not isinstance(n.get(k), str) or n[k].strip().lower() in ("", "null", "none", "unknown", "-")]
    envelope = {k: raw[k] for k in ("app", "owner", "search_name", "sid", "results_link") if k in raw}
    metadata = {"record_kind": "live_saved_alert" if context.get("trigger_type") == "webhook" else "historical_replay_of_real_saved_alert",
                "admission_policy": "kb2_saved_alert_schema_v1",
                "original_envelope": envelope,
                "envelope_complete": all(k in raw for k in ("app", "owner", "search_name", "sid", "results_link", "result")),
                "source_executions": [{"source_execution_id": exec_ref, "trigger_type": context.get("trigger_type")}],
                "event_digest": digest(event)}
    eligible = bool(t["utc"] and host and user and not missing)
    row = {"fingerprint": fp, "source_rule": rule, "canonical_host": host, "canonical_user": user,
           "identity_policy": "kb2-lab-v1;Asia/Ho_Chi_Minh",
           "raw_timestamp": json.dumps(t["raw_timestamp"], ensure_ascii=False),
           "event_time": t["utc"], "time_status": t["status"],
           "process_evidence": evidence, "parent_evidence": parent_evidence,
           "ingested_at": datetime.now(timezone.utc).isoformat(), "source_execution_ref": exec_ref,
           "correlation_state": "pending", "correlation_evidence": {}, "source_metadata": metadata}
    return {"eligible": eligible, "reason": None if eligible else "unverified_identity_time_or_required_process_fields", "row": row, "times": times}
