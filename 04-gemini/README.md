# Tích hợp Gemini REST API

Mô hình đã dùng: `gemini-3.5-flash-lite`. KB1 và KB2 sử dụng `core.http_request` gọi REST API, thay vì đưa quyền thực thi công cụ cho AI.

- Tạo credential `gemini_rest` với trường `API_KEY` trong environment `default`; không ghi giá trị thật vào file.
- Endpoint: `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent` (phiên bản đã thực nghiệm).
- POST JSON, dùng header `x-goog-api-key` tham chiếu credential; xác minh TLS, không tự follow redirect; timeout HTTP 180 giây, action 200 giây, một lần thử.
- Tạo ngữ cảnh tối thiểu, dùng system instruction và JSON Schema để giới hạn định dạng đầu ra. Parser kiểm tra HTTP thành công, candidate hợp lệ và JSON; validator kiểm tra trường phân loại, confidence, severity, evidence, MITRE và khuyến nghị.
- Decision Logic xác định ưu tiên cuối cùng. Case được tạo trước khi gọi AI, cập nhật sau khi kiểm tra kết quả. Khuyến nghị có tác động cần chuyên viên xác minh; AI không trực tiếp điều khiển firewall.

## Prompt và schema thực tế từ export

| Kịch bản | Prompt | JSON Schema |
|---|---|---|
| KB1 | [Prompt](../07-workflows/kb1-password-spraying/prompts/) | [Schema](../07-workflows/kb1-password-spraying/schemas/gemini-response.schema.json) |
| KB2 | [Prompt](../07-workflows/kb2-multi-alert-correlation/prompts/) | [Schema](../07-workflows/kb2-multi-alert-correlation/schemas/gemini-response.schema.json) |

