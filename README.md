# SOARxAI — Tích hợp AI vào hệ thống SOAR trong SOC

Tài liệu triển khai, cấu hình và mã nguồn đi kèm đồ án tốt nghiệp:

> **Nghiên cứu, xây dựng hệ thống SOAR tích hợp AI để tự động hóa phân tích và phản ứng sự cố trong SOC dựa trên mã nguồn mở.**

Mô hình kết hợp Splunk Enterprise (SIEM), Tracecat (SOAR), Gemini (LLM) và pfSense (Firewall). AI hỗ trợ phân tích và đề xuất; logic workflow kiểm tra kết quả và kiểm soát hành động phản ứng.

## Mô hình thực nghiệm

![Mô hình thực nghiệm KB1 và KB2](docs/mo-hinh-kb1-kb2.png)

| Thành phần | Địa chỉ trong lab | Vai trò |
|---|---|---|
| Splunk Enterprise 10.0.2 | 192.168.1.129 | Thu thập, tìm kiếm log và sinh cảnh báo |
| Tracecat 1.0.1 | 192.168.1.131 | Điều phối workflow và quản lý Case |
| Gemini 3.5 Flash-Lite | REST API | Phân tích dữ liệu có cấu trúc |
| Windows Server 2019 / Windows 10 | 192.168.1.140 / 192.168.1.138 | Domain Controller và endpoint KB1/KB2 |
| pfSense 2.9.0 | WAN 192.168.1.146; LAN 172.16.2.1 | Thực thi phản ứng KB3 qua SSH |
| Máy nguồn / Windows đích KB3 | 192.168.1.120 / 172.16.2.13 | Kiểm tra kết nối qua firewall |

## Hướng dẫn cài đặt và cấu hình

| STT | Thư mục | Nội dung |
|---|---|---|
| 1 | [01-splunk](01-splunk/) | Cài đặt SIEM, receiving port, index và TA |
| 2 | [02-endpoint](02-endpoint/) | Universal Forwarder, Sysmon và thu thập log Windows |
| 3 | [03-tracecat](03-tracecat/) | Docker, Tracecat, credentials và webhook |
| 4 | [04-gemini](04-gemini/) | Gemini REST API, prompt, JSON Schema và kiểm tra đầu ra |
| 5 | [05-pfsense](05-pfsense/) | WAN/LAN, alias, rule, SSH và xác minh |
| 6 | [06-detection-rules](06-detection-rules/) | Ba luật Splunk và phụ thuộc |
| 7 | [07-workflows](07-workflows/) | Ba workflow, action, script, mẫu JSON và schema bảng |
| 8 | [08-experiments](08-experiments/) | Kết quả thực nghiệm, ảnh minh chứng và giới hạn |

## Các kịch bản thực nghiệm

| Kịch bản | Chức năng | Kết quả |
|---|---|---|
| [KB1](07-workflows/kb1-password-spraying/) | Password Spraying trên SMB/Domain | Phân tích bằng Gemini, kiểm tra kết quả, cập nhật Case; không tự block |
| [KB2](07-workflows/kb2-multi-alert-correlation/) | Tương quan hành vi CMD và PowerShell | Tương quan theo bằng chứng, chống trùng lặp, phân tích AI, cập nhật Case |
| [KB3](07-workflows/kb3-controlled-response/) | Điều phối phản ứng có kiểm soát | Manual Block/Unblock; Case-based đánh giá; Automatic Block với Case mô phỏng |

![Mô hình thực nghiệm KB3](docs/mo-hinh-kb3.png)

Xem [kết quả và hình ảnh](08-experiments/). Automatic Block đã được thử nghiệm trên v5 với hồ sơ mô phỏng; bản phân phối v6 tắt cả hai chính sách tự động và schedule. Không sử dụng Human Approval tích hợp của Enterprise; người vận hành thực hiện Manual Run hoặc quản trị chính sách giới hạn trong lab.

## Lưu ý khi sử dụng

- Gói workflow được xuất từ Tracecat MCP; các ID, địa chỉ IP và credential reference cần đối chiếu trước khi nhập vào workspace khác. Bản xuất KB1 không phải snapshot v4 độc lập.
- Không công bố API key, SSH private key, token, mật khẩu, `.env`, URL webhook đầy đủ hoặc dữ liệu xác thực. Mẫu payload được thay thế; ảnh minh chứng chọn lọc từ đồ án, không phải log raw mới thu thập.
- Luật SPL tham chiếu từ kho Rule_SIEM-SOAR; chưa xác nhận giống từng byte với saved search cuối trên SIEM. Cấu hình cài đặt là tài liệu tái lập, không phải snapshot toàn bộ máy ảo.
- Chỉ sử dụng trong môi trường thực nghiệm được phép. Không coi kết quả kiểm thử lab là đánh giá hiệu năng hay độ chính xác AI ở quy mô production.

Nguồn và phạm vi export: [manifest.json](manifest.json). Kiểm tra tính toàn vẹn: [sha256.json](sha256.json).
