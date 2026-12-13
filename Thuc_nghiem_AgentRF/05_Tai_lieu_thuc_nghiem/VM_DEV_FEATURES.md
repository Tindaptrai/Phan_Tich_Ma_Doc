# Đặc trưng dev đầu tiên trong FLARE VM

Nguồn: log người dùng ngày **22/11/2026 lúc21:33:59, Asia/Saigon**. Người điều phối chưa trực tiếp đọc CSV/JSONL trong guest.

Thư mục run:

```text
C:\Lab\AgentRF\runs\dev-features-f1703ce63ca244209df6709613ed81e6
```

Log xác nhận canonical split fingerprint9aa8fc83... đúng phiên reviewed; trích45/45dev thành công, schema `features_v1_course`,21feature,15dương mô phỏngg1+30lành lab,45statusok và0mẫu cówarning. Khối kiểm tra đã đối chiếu ID/hash/domain/role/schema và các giá trị CSV với bằng chứng JSONL.

| Feature | Min | Max | Mean |
|---|---:|---:|---:|
| kich_thuoc | 20480 | 26624 | 23608.888889 |
| so_section | 11 | 11 | 11 |
| so_dll | 9 | 13 | 10.866667 |
| so_import | 49 | 66 | 58.488889 |
| entropy_max | 5.442 | 5.664 | 5.562956 |
| so_chuoi | 102 | 130 | 116.6 |
| api_net | 0 | 6 | 3.733333 |
| api_dyn | 2 | 2 | 2 |

`so_section` và `api_dyn` là hằng trên45dev, vì vậy không mang thông tin phân biệt hai lớp trong dev quan sát được. Giữ nguyên21cột cho baseline tái hiện; không tự xóa cột hay thêm feature theo kết quả holdout. Không suy ra packing/tính độc từ entropy hay số API mạng đơn lẻ.

## Trạng thái nghiên cứu

Đã qua kiểm tính nhất quán dữ liệu và xem khoảng giá trị. Chưa có bằng chứng đối chiếu mẫu dev bằng công cụ PE thứ hai; việc này vẫn phải hoàn tất trước khi khóa hệ thống. Chuẩn bị fit **baseline sơ bộ200cây,seed198,CVphân tầng3fold**, khôngfreeze/test. Nếu đối chiếu công cụ phát hiện sai phép đo, lưu bản chẩn đoán này rồi sửa/fit bản mới trêndev; không gọi đây là model cuối cùng.

CV nội bộ có thể chứa biến thể cùng nguồn ở các fold, nên chưa đánh giá được khả năng phát hiện thế hệg2 hoặc họ mã độc độc lập. Baseline đoán toàn âm trêndev có accuracy30/45=66.67%, cần đọc cùngRecall/F1/FPR vàconfusioncounts.

Khối huấn luyện đã chạy trọn trên feature fixture45dòng/21cột, giữ `synthetic_fixture` trong kiểm thử, xác nhận modelIDs/hashes/schema/settings vàOOF45dự đoán/3fold. Không dùng số đo fixture làm hiệu quả phát hiện. Đã nhận log baseline/CV thật từguest21:41; xem [RF baseline](VM_RF_BASELINE.md).
