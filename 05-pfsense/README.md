# Cấu hình pfSense cho KB3

| Thành phần | Địa chỉ lab |
|---|---|
| Tracecat | 192.168.1.131 |
| pfSense WAN | 192.168.1.146/24 |
| pfSense LAN | 172.16.2.1/24 |
| Nguồn kiểm thử | 192.168.1.120 |
| Windows Victim | 172.16.2.13 |

Tạo Alias `SOAR_BLOCK_SRC` (Host/IP; mục mồi 192.0.2.254). Cấu hình các rule trên WAN theo thứ tự tương đối:

| Rule | Action | Protocol | Source | Destination |
|---|---|---|---|---|
| KB3_ALLOW_TRACECAT_SSH | Pass | TCP | 192.168.1.131 | 192.168.1.146:22 |
| KB3_SOAR_BLOCK_SOURCE | Block, log | IPv4 any | SOAR_BLOCK_SRC | 172.16.2.13 |
| KB3_ALLOW_LAB_ICMP | Pass, log | ICMP Echo Request | 192.168.1.120 | 172.16.2.13 |

Rule ICMP nằm dưới rule Block, chỉ phục vụ kiểm thử; Disable reply-to theo cấu hình lab. Xác thực SSH bằng khóa, giữ kiểm tra host key; lưu private key trong credential Tracecat `ssh.PRIVATE_KEY`, không commit.

Kiểm tra trên nguồn thử nghiệm: `ip route get 172.16.2.13` phải đi qua WAN pfSense 192.168.1.146. Trên pfSense, `pfctl -t SOAR_BLOCK_SRC -T show` và `pfctl -vvsr | grep -A 5 KB3_SOAR_BLOCK_SOURCE` dùng để đối chiếu bảng và bộ đếm. Dùng ping trước/sau và Firewall Log để kiểm tra hiệu lực. Thay đổi bảng PF runtime không đồng nghĩa cấu hình chặn tồn tại sau reboot hoặc reload; cần đối soát nếu trạng thái thay đổi.

## Hình ảnh minh họa

**Alias SOAR_BLOCK_SRC**

![Alias SOAR_BLOCK_SRC](images/alias.png)

**Các rule WAN trong KB3**

![Các rule WAN trong KB3](images/wan-rules.png)

**Rule chỉ cho phép Tracecat kết nối SSH**

![Rule chỉ cho phép Tracecat kết nối SSH](images/ssh-rule.png)

