# Workflow Tracecat

Ba workflow dùng trong thực nghiệm, gồm 50 action và 35 script Python. Xem định nghĩa trong `workflow.json`, tham số từng action trong `actions.json`, hướng dẫn triển khai trong `deployment.json` và README của từng kịch bản.

| Kịch bản | Workflow | Published version | Trigger |
|---|---|---|---|
| [KB1](kb1-password-spraying/) | TEST - KB1 Password Spraying Gemini | 4 | Splunk webhook |
| [KB2](kb2-multi-alert-correlation/) | SOC - Multi-Alert Correlation and Analysis | 6 | Splunk webhook (hai rule) |
| [KB3](kb3-controlled-response/) | TEST - KB3 Controlled Incident Response | 6 | Manual / Schedule |

- [Schema bảng và unique index](table-schemas/)
- [Manifest nguồn export](../manifest.json)

KB1 là định nghĩa hiện tại đọc từ MCP, không có snapshot v4 độc lập. KB2 và KB3 đã được Codex đối chiếu bản nghiệm thu. KB3 v5 dùng để thử Automatic Block; v6 là bản an toàn sau nghiệm thu. Khi nhập lại, giữ webhook, schedule và chính sách tự động tắt; thay credential và ID phù hợp workspace mới. Các mẫu JSON đã thay dữ liệu, không phải log thực nghiệm thật.
