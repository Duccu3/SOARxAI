# Rule phát hiện trên Splunk

Ba rule gốc được lưu trong repository đã công bố: https://github.com/Duccu3/Rule_SIEM-SOAR

| Kịch bản | Rule | Nguồn |
|---|---|---|
| KB1 | [Detect Windows Brute Force Login](https://github.com/Duccu3/Rule_SIEM-SOAR/blob/main/Detect%20Windows%20Brute%20Force%20Login) | Windows Security, EventCode 4625 |
| KB2 | [CMD String Command](https://github.com/Duccu3/Rule_SIEM-SOAR/blob/main/CMD%20String%20Command) | Endpoint.Processes CIM |
| KB2 | [Detect Powershell Execution](https://github.com/Duccu3/Rule_SIEM-SOAR/blob/main/Detect%20Powershell%20Execution) | Sysmon EventCode 1 |

Cả hai alert KB2 gửi về cùng webhook của workflow tương quan. Rule CMD phụ thuộc các macro Splunk Security Content và lookup `vncs_cmd_noise_lab.csv`; export cả phụ thuộc nếu cần tái triển khai.

Lưu ý: SPL đang có trên GitHub được kiểm tra ở thời điểm chuẩn bị phụ lục, không được xác nhận là bản saved search cuối cùng tại SIEM. Rule KB1 trên kho chỉ lọc EventCode 4625 và có tham chiếu `success_count`/`succeeded_users` chưa được tính trong truy vấn đó. Cần export trực tiếp saved search cuối cùng, đối chiếu các trường với payload thực nghiệm; không tự sửa logic phát hiện để làm khớp báo cáo.
