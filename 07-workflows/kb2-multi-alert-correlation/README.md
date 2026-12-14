# SOC - Multi-Alert Correlation and Analysis

- Published version 6
- Workflow UUID b27e158e-2250-41da-8a8e-b419f2856468
- Draft revision đọc qua MCP 8b7d9eb74550623c6846c76131e3ac4e3e3ce0d36588c35c6172732068e23e85
- Định nghĩa MCP hiện tại khớp bản đọc lại tại nghiệm thu version 6.

Định nghĩa lồng trong workflow.json theo cấu trúc MCP. Khi cài ở workspace mới, dùng đối tượng definition làm đầu vào DSL, đặt title như trong metadata và áp dụng thiết lập trigger theo deployment.json. JSON cũng là một dạng YAML 1.2 hợp lệ nếu công cụ nhập yêu cầu nội dung YAML. Giữ refs, dependency và expression cùng nhau.

workflow.json là nguồn cấu hình đầy đủ. actions.json tách tham số để tra cứu và trỏ tới file Python tương ứng. Các file python/*.py giữ nguyên nội dung script đọc qua MCP. Các mẫu trong samples dùng dữ liệu minh họa đã thay thế và không dùng làm bằng chứng nghiệm thu.

## Cấu hình KB2

1. Tạo kb2_events_test_gemini và kb2_correlations_test_gemini theo ../table-schemas/. Tạo unique index lần lượt trên fingerprint và record_key trước khi bật ingest.
2. Tạo credential gemini_rest với key API_KEY trong environment default. Giữ nguyên logic gọi Gemini REST, parse và validate; prompts/ và schemas/ là trích xuất nguyên bản.
3. Dùng hai Saved Alert đúng tên CMD String Command và Detect Powershell Execution. Rà cấu hình provenance trong prepare_kb2_event.py theo môi trường lab. KB2 ràng buộc app, owner, SID và results_link.
4. Trước khi bật webhook, kiểm tra cửa sổ thời gian, claim, reservation, thế hệ Case và receipt bằng một cặp sự kiện lab được duyệt.

Các file samples có đúng dạng envelope và ví dụ các trường SPL, với SID, danh tính và command line đã thay thế. Validator provenance và kiểm tra tương quan có thể từ chối chúng; chúng dành cho mô tả cấu trúc.

## Hình ảnh minh họa

**Workflow KB2**

![Workflow KB2](images/workflow.png)

