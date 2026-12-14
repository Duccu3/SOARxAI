# Thu thập log Windows

Cài Splunk Universal Forwarder và Sysmon trên máy Windows/Domain Controller trong lab. Thiết lập cấu hình nguồn log và đích chuyển tiếp tới SIEM 192.168.1.129:9997. Kiểm tra nguồn Windows Security và Sysmon Process Create trên Splunk trước khi bật saved alerts.

Kho cấu hình đã có: https://github.com/Duccu3/SplunkUF_Install

Các tệp được liệt kê trên GitHub: `input.conf`, `output.conf`, `script_install_windows_new.ps1`, `UNINSTALL_GUIDE.ps1`, `sysmonconfig.xml`, `Sysmon.exe`. Đọc script và chỉnh địa chỉ, tên index, đường dẫn theo môi trường trước khi chạy. Ưu tiên tải binary Sysmon từ Microsoft; không cần sao chép binary vào kho mới. Không công bố mật khẩu cài đặt hoặc log có dữ liệu nhạy cảm.
