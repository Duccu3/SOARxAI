# TEST - KB3 Controlled Incident Response

- Published version 6
- Workflow UUID 42ee28c4-c0c2-40d4-8051-4169705cb0ec
- Draft revision đọc qua MCP 9aca112f76e9a89a8389abb86605e92b9c591b0591941d7c3d70fb1c793e51ce
- Định nghĩa MCP hiện tại khớp bản cấu hình an toàn được phục hồi và publish version 6 sau nghiệm thu.

Định nghĩa lồng trong workflow.json theo cấu trúc MCP. Khi cài ở workspace mới, dùng đối tượng definition làm đầu vào DSL, đặt title như trong metadata và áp dụng thiết lập trigger theo deployment.json. JSON cũng là một dạng YAML 1.2 hợp lệ nếu công cụ nhập yêu cầu nội dung YAML. Giữ refs, dependency và expression cùng nhau.

workflow.json là nguồn cấu hình đầy đủ. actions.json tách tham số để tra cứu và trỏ tới file Python tương ứng. Các file python/*.py giữ nguyên nội dung script đọc qua MCP. Các mẫu trong samples dùng dữ liệu minh họa đã thay thế và không dùng làm bằng chứng nghiệm thu.

## Cấu hình KB3

1. Tạo kb3_response_ledger từ ../table-schemas/kb3_response_ledger.json và tạo unique index trên record_key.
2. Cấu hình credential ssh, key PRIVATE_KEY, trong Tracecat. Thay trường host_public_key của bốn action SSH bằng public host key pfSense đã xác minh từ kênh quản trị. Không đổi host_key_checking. Placeholder là phần thay thế phục vụ phân phối.
3. Giữ workflow, Webhook và Schedule offline khi nhập. Workflow đóng gói từ bản an toàn version 6. Normal Policy và Lab Test Policy đều false, PREVIEW_ONLY là true, xác minh nguồn Schedule đang tắt. Không tạo Case hoặc bật policy từ mẫu.
4. Đối chiếu firewall, bảng SOAR_BLOCK_SRC, destination, allowlist và protected IP list trong định nghĩa trước khi vận hành trên lab. Manual Unblock yêu cầu ownership do KB3 quản lý và readback xác nhận đã gỡ mục. Không có tự động Unblock.
5. Nếu thực nghiệm Automatic trong một đợt riêng, dùng Case tổng hợp có tag lab_test, UUID thật, timestamp còn trong 300 giây và hash fixture đúng projection. Preview trước khi bật policy. Không dùng Case lịch sử làm fixture.

Những IP 192.0.2.x và UUID cố định trong samples chỉ dành cho tài liệu. Chúng không nằm trong allowlist thực thi của workflow gốc. Lịch PT1M hiện có được giữ với status offline. Các mốc lịch thực nghiệm cũ chỉ là cấu hình đã đọc lại, không được kích hoạt.

## Hình ảnh minh họa

**Workflow KB3**

![Workflow KB3](images/workflow.png)

