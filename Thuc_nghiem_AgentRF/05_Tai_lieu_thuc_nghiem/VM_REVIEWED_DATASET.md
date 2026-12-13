# Dataset reviewed đầu tiên trong FLARE VM

Nguồn: log người dùng ngày **22/11/2026, 21:26:26, Asia/Saigon**. Script có checksum đúng trước khi chạy. Người điều phối chưa trực tiếp đọc các CSV hoặc EXE trong guest.

## Kết quả theo log

| Nhóm | Số | Nhãn | Vai trò E2 |
|---|---:|---:|---|
| g1 mô phỏng của GV | 15 | 1 | dev |
| Lành MinGW của GV | 30 | 0 | dev |
| g2 mô phỏng của GV | 15 | 1 | test |
| Đối chứng Windows, build19045 | 80 | 0 | test |

Tổng140 = 30 dương mô phỏng + 110 âm theo quy ước lab. Collector báo chọn đủ80Windows; helper xác nhận hash và xuất toàn bộ artifact thành công. E2 là45dev/95test, không phải randomsplit80/20. Windows chỉ nằm ởtest trong phép chia này.

DataRoot trong guest:

```text
C:\Lab\AgentRF\datasets\reviewed-2618e2f8fee342dcb2a8d4f6b34b5ec4\dataset
```

Các file bên dưới root này: `manifest.reviewed.csv`, `e2_split.csv`, `source_mapping.csv`, `provenance.json`, `summary.json`; sample paths bắt đầu bằng `samples/`.

Canonical split fingerprint:

```text
9aa8fc83c55e1ecf0e901675fb18401a535b2c41280c56d54b0998ceca0ea347
```

Reviewer theo log: `LAB_REVIEWER`; reviewed_at_utc `2026-11-22T14:26:25Z`. Trạng thái kiểm chéo độc lập vẫn `pending`, chưa tự đánh dấu hoàn tất.

## Việc tiếp theo

Log guest21:33 đã xác nhận trích45dev đủ21feature,45statusok,0warning; xem [đặc trưng dev](VM_DEV_FEATURES.md). Bước tiếp là baselineRF/CV sơ bộ trêndev, hoàn tất đối chiếu công cụ PE thứ hai trướcfreeze. Giữ95test chưa vào parser PE đến khi đã khóa feature/model/prompt. Hiện chưa có log modelRF/CV hay metric test thực từguest.

Đã chuẩn bị khối PowerShell dev-only, kiểm fingerprint đúng phiên ở trên và đối chiếu CSV với JSONL. Người điều phối thử trọn khối trên45PE fixture hợp lệ +95holdout fixture không parse được, nhận45dòng/21feature/45statusok; thử fingerprint sai dừng trước tạo output. Đây là kiểm chức năng trên host, chưa phải kết quả phép đo mẫu thật.
