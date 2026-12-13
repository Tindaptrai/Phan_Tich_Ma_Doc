# Inventory bộ mẫu Buổi 02 trong FLARE VM

Nguồn: JSON và log PowerShell do người dùng gửi, thời điểm **22/11/2026, 21:00:19, Asia/Saigon**. Người điều phối chưa trực tiếp đọc CSV hoặc EXE trong guest.

## Kết quả ghi nhận

| Hạng mục | Theo log guest |
|---|---:|
| EXE tìm thấy | 60 |
| SHA-256 duy nhất | 60 |
| Bản sao trùng SHA-256 | 0 |
| Tên và kích thước khớp inventory tham khảo | 60/60 |
| Gợi ý g1 | 15 |
| Gợi ý g2 | 15 |
| Gợi ý benign_lab | 30 |
| Tên tham khảo còn thiếu | 0 |

Data root trong guest:

```text
LAB_USER_HOME\Downloads\mau
```

Các đầu ra nằm trong:

```text
C:\Lab\AgentRF\metadata\intake-63e104abd3ad4a2b83642d7c4f73fa0b
  manifest.draft.csv
  inventory.csv
  duplicates.csv
  summary.json
```

## Ý nghĩa và bước tiếp

Manifest nháp đã được tạo và qua bộ kiểm schema trong guest. Mọi nhãn vẫn là `unknown/pending_review`. Khớp tên/kích thước không chứng minh nguồn gốc byte hoặc nhãn; cần xác nhận nguồn ZIP GV và đối chiếu định nghĩa nhãn môn học trước khi tạo bản reviewed riêng.

Chưa có bằng chứng trích feature, huấn luyện hay mở holdout. Việc đọc byte g2 trong lần này chỉ phục vụ tính hash, được phép trong giai đoạn inventory.

30 ứng viên lành của lab đang cùng một nguồn tạm. Không chia origin theo từng file để ép đủ điều kiện E2. Cần nguồn lành độc lập có căn cứ, theo kế hoạch là 80 EXE Windows từ môi trường có căn cứ sạch.

Người dùng đã xác nhận ở lượt tiếp theo: 60 file lấy trực tiếp từ ZIP gốc GV và FLARE VM chưa từng chạy EXE nghi mã độc. Đã chuẩn bị [lệnh duyệt và bổ sung Windows](REVIEWED_DATASET.md); chưa có log chạy bước này trong guest.
