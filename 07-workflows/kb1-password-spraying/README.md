# TEST - KB1 Password Spraying Gemini

- Published version 4
- Workflow UUID c5381cdb-b813-434a-874f-a522bdbf8fda
- Draft revision đọc qua MCP 5cae8dd2dbda6a4840f4a42987dea263b02ffdbb510b536f94e815e82b71354b
- MCP get_workflow trả định nghĩa draft hiện tại và list_workflows xác nhận published version 4. MCP không xuất riêng snapshot version 4 để đối chiếu byte theo byte.

Định nghĩa lồng trong workflow.json theo cấu trúc MCP. Khi cài ở workspace mới, dùng đối tượng definition làm đầu vào DSL, đặt title như trong metadata và áp dụng thiết lập trigger theo deployment.json. JSON cũng là một dạng YAML 1.2 hợp lệ nếu công cụ nhập yêu cầu nội dung YAML. Giữ refs, dependency và expression cùng nhau.

workflow.json là nguồn cấu hình đầy đủ. actions.json tách tham số để tra cứu và trỏ tới file Python tương ứng. Các file python/*.py giữ nguyên nội dung script đọc qua MCP. Các mẫu trong samples dùng dữ liệu minh họa đã thay thế và không dùng làm bằng chứng nghiệm thu.

## Cấu hình KB1

1. Tạo credential gemini_rest với key API_KEY trong environment default của Tracecat. Điền giá trị từ nguồn quản trị credential của lab.
2. Kiểm tra gemini_model_config và gemini_rest_analysis. Action gọi Gemini REST trực tiếp. Response schema và prompt được tách tại prompts/ và schemas/.
3. Xác nhận Splunk gửi JSON với result là object. Validator yêu cầu detection_id LAB-T1110.003. Workflow tạo Case trước Gemini và cập nhật Case sau khi phân tích được parse và validate.
4. Nếu dùng webhook, tạo URL riêng trong workspace đích và cấu hình trên Splunk qua kênh quản trị. Gói phân phối giữ webhook offline.

Mẫu dùng IP dành cho tài liệu, hostname và tài khoản minh họa. Không kèm SID, URL chứa token hoặc payload từ execution thật.
