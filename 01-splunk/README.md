# Cài đặt và cấu hình Splunk Enterprise

Phiên bản trong báo cáo: 10.0.2. Máy SIEM: 192.168.1.129 (mô hình thực nghiệm chương 3).

1. Tải gói Splunk Enterprise 10.0.2 từ trang chính thức, cài đặt trên Ubuntu.
2. Chạy Splunk bằng tài khoản dịch vụ phù hợp, khởi tạo và cấu hình tự khởi động.
3. Settings > Forwarding and receiving > Configure receiving: mở TCP 9997 cho forwarder trong mạng lab.
4. Tạo các index cần cho Windows và Sysmon; cài TA, CIM và các macro/lookup mà rule sử dụng. Đối chiếu tên index với dữ liệu và truy vấn thực tế.
5. Kiểm tra dữ liệu đến từ endpoint; sau đó tạo saved alerts tại Search & Reporting và cấu hình Webhook Alert Action trỏ đến workflow tương ứng.

Tài liệu chính thức: https://help.splunk.com/en/splunk-enterprise
Rule tham khảo: [06-detection-rules](../06-detection-rules/).
Không lưu URL webhook thật trong kho mã.

## Hình ảnh minh họa

**Cấu hình receiving TCP 9997**

![Cấu hình receiving TCP 9997](images/receiving-port.png)

**Danh sách index**

![Danh sách index](images/indexes.png)

**Ứng dụng và TA**

![Ứng dụng và TA](images/ta-apps.png)


## Các lệnh cài đặt trong phụ lục

```bash
wget -O splunk-10.0.2-e2d18b4767e9-linux-amd64.deb https://download.splunk.com/products/splunk/releases/10.0.2/linux/splunk-10.0.2-e2d18b4767e9-linux-amd64.deb
sudo apt install ./splunk-10.0.2-e2d18b4767e9-linux-amd64.deb
sudo -u splunk /opt/splunk/bin/splunk start --accept-license
sudo /opt/splunk/bin/splunk enable boot-start -user splunk -group splunk -systemd-managed 1
sudo systemctl daemon-reload
sudo systemctl start Splunkd
sudo systemctl enable Splunkd
```

Các lệnh là cấu hình tham khảo theo phụ lục; kiểm tra tài khoản dịch vụ, phiên bản và điều kiện cấp phép trước khi cài.
