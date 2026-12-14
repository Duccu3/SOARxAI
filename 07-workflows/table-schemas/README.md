# Tracecat table schemas

Schema đọc từ get_table của Tracecat MCP. Các tệp JSON giữ tên, kiểu, nullability, mặc định, options và cờ index. Tracecat MCP mô tả create_column_index là thao tác tạo unique index; các cột có index được liệt kê trong indexes.

| Bảng | Unique index |
|---|---|
| kb2_events_test_gemini | fingerprint |
| kb2_correlations_test_gemini | record_key |
| kb3_response_ledger | record_key |

Tạo các cột trước, sau đó tạo index trên đúng cột được liệt kê. Tracecat tự quản lý cột hệ thống. Không kèm dữ liệu event, hàng ledger, nội dung Case hay execution log.
