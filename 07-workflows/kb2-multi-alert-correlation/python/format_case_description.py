import string
from datetime import datetime, timedelta, timezone

# Vietnam used UTC+07:00 for the lab dates. Format in Asia/Ho_Chi_Minh
# where tzdata is available, with the same fixed offset as a sandbox fallback.
try:
    from zoneinfo import ZoneInfo
    VIETNAM = ZoneInfo("Asia/Ho_Chi_Minh")
except (ImportError, KeyError):
    VIETNAM = timezone(timedelta(hours=7))

MITRE_NAMES = {
    "T1047": "Windows Management Instrumentation",
    "T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1003": "OS Credential Dumping",
}
BEHAVIORS = {
    "wmi_parent": "Cảnh báo CMD ghi nhận WmiPrvSE.exe là tiến trình cha.",
    "cmd_launches_powershell": "Cảnh báo CMD ghi nhận cmd.exe gọi PowerShell.",
    "powershell_execution": "Cảnh báo PowerShell ghi nhận powershell.exe được thực thi.",
    "powershell_parent_cmd": "Cảnh báo PowerShell ghi nhận cmd.exe là tiến trình cha.",
    "exact_parent_command_match": "Digest dòng lệnh CMD khớp với digest dòng lệnh tiến trình cha của PowerShell.",
    "downloadstring_observed": "Cảnh báo PowerShell có dấu hiệu sử dụng DownloadString. Chưa xác minh tải nội dung thành công.",
    "invoke_mimikatz_observed": "Cảnh báo PowerShell có tham chiếu Invoke-Mimikatz. Chưa xác minh thu thập thông tin xác thực thành công.",
}
MISSING = {
    "Remote origin unverified": "Chưa xác minh nguồn gọi WMI từ xa.",
    "Process GUID/PID lineage unavailable": "Chưa có dữ liệu GUID/PID để xác minh đầy đủ quan hệ cha–con.",
    "Execution and credential-access outcomes unverified": "Chưa xác minh kết quả thực thi hoặc truy cập thông tin xác thực.",
}
LABELS = {
    "suspicious": "Đáng ngờ", "benign": "Lành tính", "inconclusive": "Chưa đủ kết luận",
    "unknown": "Chưa xác định", "informational": "Thông tin", "low": "Thấp",
    "medium": "Trung bình", "high": "Cao", "critical": "Nghiêm trọng",
    "needs_investigation": "Cần điều tra", "needs_review": "Cần rà soát",
    "completed": "Đã hoàn thành", "not_completed": "Chưa hoàn thành",
}

def md(value):
    if value is None or value == "":
        return "Chưa có dữ liệu"
    if type(value) is bool:
        return "Có" if value else "Không"
    return "".join("\\" + c if c in string.punctuation else c
                   for c in " ".join(str(value).splitlines()))

def label(value):
    return LABELS.get(value, value) if isinstance(value, str) else value

def display_time(raw):
    if not isinstance(raw, str):
        return "Chưa có thời gian"
    try:
        instant = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return "Thời gian không hợp lệ"
    if instant.tzinfo is None:
        return "Thời gian thiếu múi giờ"
    local = instant.astimezone(VIETNAM)
    fraction = ("." + f"{local.microsecond:06d}".rstrip("0")) if local.microsecond else ""
    return local.strftime("%d/%m/%Y %H:%M:%S") + fraction + " UTC+7"

def main(prepared, analysis, decision):
    bundle, candidate = prepared["bundle"], prepared["candidate"]
    facts = bundle["facts"]
    timeline = bundle["timeline"]
    evidence = candidate.get("evidence") or {}
    correlation = evidence.get("correlation") or {}
    cmd = evidence.get("cmd_process_facts") or {}
    ps = evidence.get("powershell_process_facts") or {}
    parent = evidence.get("powershell_parent_facts") or {}
    flags = {
        "wmi_parent": cmd.get("parent_is_wmiprvse") is True,
        "cmd_launches_powershell": cmd.get("cmd_launches_powershell") is True,
        "powershell_execution": ps.get("powershell_execution") is True,
        "powershell_parent_cmd": parent.get("is_cmd") is True,
        "exact_parent_command_match": (
            facts.get("exact_parent_command_match") is True
            and bool(cmd.get("command_digest"))
            and cmd.get("command_digest") == parent.get("parent_command_digest")
        ),
        "downloadstring_observed": ps.get("downloadstring_observed") is True,
        "invoke_mimikatz_observed": ps.get("invoke_mimikatz_observed") is True,
    }
    sequence = []
    if flags["wmi_parent"]:
        sequence.append("WmiPrvSE.exe")
    if flags["cmd_launches_powershell"]:
        sequence.append("cmd.exe")
    if flags["powershell_execution"]:
        sequence.append("powershell.exe")
    display_times = [display_time(t.get("event_time_utc")) for t in timeline]
    dates = list(dict.fromkeys(t.split(" ", 1)[0] for t in display_times if t.endswith(" UTC+7")))
    model = analysis.get("model")
    model_version = analysis.get("model_version")
    model_line = "- **Model:** " + md(model)
    if model_version and model_version != model:
        model_line += " (API trả ModelVersion: " + md(model_version) + ")"
    summary, rationale = analysis.get("summary"), analysis.get("rationale")
    lines = [
        "## I. Thông tin cảnh báo", "",
        "- **Máy đích:** " + md(bundle.get("host")),
        "- **Tài khoản:** " + md(bundle.get("account")),
        "- **Ngày phát sinh (UTC+7):** " + md(", ".join(dates)),
    ]
    lines.append("- **Hai rule:** " + ", ".join(md(t.get("source_rule")) for t in timeline))
    lines += ["", "## II. Chuỗi hành vi và kết quả tương quan", ""]
    lines += [f"{i}. " + md(time) + " · " + md(t.get("source_rule"))
              for i, (t, time) in enumerate(zip(timeline, display_times), 1)]
    lines += [
        "", "- **Chuỗi tiến trình ghi nhận:** " + md(" → ".join(sequence)),
        "- **Độ chênh thời gian (giây):** " + md(bundle.get("delta_seconds")),
        "- **Cửa sổ tương quan (phút):** " + md(correlation.get("window_minutes")),
        "- **Digest dòng lệnh cha khớp:** " + ("Có" if flags["exact_parent_command_match"] else "Chưa xác minh"),
        "- **Kết quả tương quan:** " + ("Khớp hai cảnh báo" if facts.get("strict_correlation") is True else "Chưa xác minh"),
        "- **Giới hạn:** Tương quan theo thời gian và dấu hiệu tiến trình. Chưa xác minh đầy đủ quan hệ nhân quả hoặc chuỗi cha–con bằng GUID/PID.",
        "", "## III. Kết quả phân tích AI", "",
        model_line,
        "- **Phân loại:** " + md(label(analysis.get("classification"))) + " (" + md(analysis.get("classification")) + ")",
        "- **Độ tin cậy tự đánh giá của AI:** " + md(analysis.get("confidence")) + " (không phải xác suất máy bị xâm nhập)",
        "- **Mức nghiêm trọng AI:** " + md(label(analysis.get("severity"))),
    ]
    if summary:
        lines.append("- **Tổng quan AI:** " + md(summary))
    if rationale and " ".join(rationale.split()).casefold() != " ".join((summary or "").split()).casefold():
        lines.append("- **Nhận định AI:** " + md(rationale))
    lines += ["", "**Bằng chứng từ workflow**", ""]
    lines += ["- " + BEHAVIORS[k] for k in (
        "wmi_parent", "cmd_launches_powershell", "powershell_execution",
        "powershell_parent_cmd", "exact_parent_command_match") if flags[k]] or ["- Chưa có dữ liệu"]
    lines += ["", "**Dấu hiệu trong nội dung lệnh**", ""]
    lines += ["- " + BEHAVIORS[k] for k in ("downloadstring_observed", "invoke_mimikatz_observed") if flags[k]] or ["- Chưa ghi nhận dấu hiệu bổ sung."]
    lines += ["", "**MITRE ATT&CK theo kết quả AI**", ""]
    lines += ["- " + md(item.get("id")) + " · " + md(MITRE_NAMES.get(item.get("id")))
              + " · Căn cứ AI: " + md(item.get("basis"))
              for item in analysis.get("mitre_techniques", [])] or ["- Chưa có ánh xạ."]
    lines += ["", "**Thông tin cần xác minh**", ""]
    lines += ["- " + md(MISSING.get(item, item)) for item in analysis.get("missing_evidence", [])] or ["- Chưa có dữ liệu"]
    lines += ["", "## IV. Khuyến nghị xử lý", ""]
    for i, rec in enumerate(analysis.get("recommended_actions", []), 1):
        lines += [f"{i}. **" + md(rec.get("action")) + "**",
                  "   - **Lý do:** " + md(rec.get("reason")),
                  "   - **Mức rủi ro:** " + md(label(rec.get("risk"))),
                  "   - **Yêu cầu phê duyệt:** " + md(rec.get("requires_approval"))]
    if not analysis.get("recommended_actions"):
        lines.append("AI chưa đưa ra khuyến nghị.")
    # This description is persisted together with analysis_status=completed.
    lines += ["", "## V. Kết luận xử lý", "",
              "- **Ưu tiên cuối:** " + md(label(decision.get("final_priority"))),
              "- **Hướng xử lý:** " + md(label(decision.get("disposition"))),
              "- **Trạng thái phân tích:** " + md(label(prepared.get("analysis_status", "completed"))),
              "- **Yêu cầu chuyên viên SOC rà soát:** " + md(decision.get("analyst_review_required")),
              "- **Đã xác nhận máy bị xâm nhập:** " + md(decision.get("confirmed_compromise"))]
    return "\n".join(lines)
