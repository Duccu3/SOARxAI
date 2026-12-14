import string

def main(alert, analysis, decision):
    def md(value, missing="Chưa có dữ liệu"):
        if value is None or value == "":
            return missing
        if isinstance(value, bool):
            return "Có" if value else "Không"
        text = " ".join(str(value).splitlines()).strip()
        return "".join("\\" + char if char in string.punctuation else char for char in text) or missing

    def rows(items):
        return [f"| **{label}** | {md(value)} |" for label, value in items]

    def accounts(key):
        return ", ".join(md(user) for user in (alert.get(key) or [])) or "Không có tài khoản trong dữ liệu"

    lines = [
        "## I. Thông tin cảnh báo", "", "| Trường | Giá trị |", "| --- | --- |",
        *rows([
            ("Thời gian sự kiện", alert.get("event_time")),
            ("Nguồn cảnh báo", f'Splunk · {alert["search_name"]}' if alert.get("search_name") else "Splunk"),
            ("Rule name", alert.get("rule_name")),
            ("Detection ID", alert.get("detection_id")),
            ("Source IP", alert.get("src_ip")),
            ("Destination Host", alert.get("host")),
            ("MITRE ATT&CK", alert.get("mitre_technique")),
        ]),
        "", "## II. Thống kê hành vi", "",
        f'- **Failure count:** {md(alert.get("failure_count"))}',
        f'- **Success count:** {md(alert.get("success_count"))}',
        f'- **Unique targeted users:** {md(alert.get("unique_users"))}',
        f'- **Tài khoản bị nhắm tới:** {accounts("attempted_users")}',
        f'- **Tài khoản xác thực thành công:** {accounts("succeeded_users")}',
        "", "## III. Kết quả phân tích AI", "", "| Trường | Giá trị |", "| --- | --- |",
        *rows([
            ("Model", analysis.get("model")), ("Provider", analysis.get("provider")),
            ("Classification", analysis.get("classification")), ("Confidence", analysis.get("confidence")),
            ("AI severity", analysis.get("severity")),
        ]),
        "", f'**Summary:** {md(analysis.get("summary"))}', "", "**Evidence**", "",
    ]
    lines.extend([f"- {md(item)}" for item in (analysis.get("evidence") or [])] or ["- Chưa có dữ liệu"])
    lines.extend(["", "**MITRE mapping**", ""])
    lines.extend([
        f'- {md(item.get("technique_id"))} · {md(item.get("name"))}'
        for item in (analysis.get("mitre") or [])
    ] or ["- Chưa có dữ liệu"])
    lines.extend(["", "## IV. Khuyến nghị xử lý", ""])
    for i, item in enumerate(analysis.get("recommended_actions") or [], 1):
        lines.extend([
            f'{i}. **{md(item.get("action"))}**',
            f'   - **Lý do:** {md(item.get("reason"))}',
            f'   - **Risk:** {md(item.get("risk"))}',
            f'   - **Yêu cầu phê duyệt:** {md(item.get("requires_approval"))}',
        ])
    if not analysis.get("recommended_actions"):
        lines.append("Chưa có khuyến nghị.")
    lines.extend([
        "", "## V. Kết luận xử lý", "",
        f'- **Final priority:** {md(decision.get("final_priority"))}',
        f'- **Disposition:** {md(decision.get("disposition"))}',
        f'- **Analyst review required:** {md(decision.get("analyst_review_required"))}',
        f'- **Analysis status:** {md(analysis.get("analysis_status"))}',
        f'- **Simulation mode:** {md(analysis.get("simulation_mode"))}',
    ])
    return "\n".join(lines)
