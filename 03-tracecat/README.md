# Cài đặt Tracecat SOAR

Tracecat 1.0.1, self-hosted bằng Docker Compose, tại `/opt/tracecat`.

1. Cài Docker Engine, Docker Compose plugin và Git trên Ubuntu theo hướng dẫn chính thức.
2. Clone đúng phiên bản: `git clone --branch 1.0.1 --depth 1 https://github.com/TracecatHQ/tracecat.git`.
3. Chạy `env.sh` trong thư mục repo để khởi tạo `.env` và các khóa; cấu hình URL truy cập HTTPS của lab, tài khoản quản trị và mật khẩu riêng. Không commit `.env` hoặc bản sao lưu.
4. Kiểm tra `docker compose config --services`, kéo image với `docker compose pull`, khởi động theo hướng dẫn của bản 1.0.1, kiểm tra `docker compose ps`.
5. Tạo workspace, credentials và bảng dữ liệu cần thiết. Import workflow đã được xuất và khử bí mật nếu có; xác minh schema, dependency, credential reference, table ID rồi validate.
6. Webhook chỉ bật cho KB1/KB2 khi kiểm thử. KB3 không dùng webhook; Schedule và chính sách tự động tắt mặc định.

Nguồn nền tảng: https://github.com/TracecatHQ/tracecat
Tài liệu: https://docs.tracecat.com/
