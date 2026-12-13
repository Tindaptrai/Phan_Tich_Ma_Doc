# Duyệt bộ lab và bổ sung đối chứng Windows

Ngày 22/11/2026, người dùng xác nhận bộ 60 EXE lấy trực tiếp từ ZIP gốc của GV và FLARE VM chưa từng chạy EXE nghi mã độc. Các xác nhận này là căn cứ nguồn được ghi trong provenance; chưa có xác minh forensic độc lập về toàn bộ hệ điều hành.

## Đầu vào và cách chọn

- Draft trong guest: `C:\Lab\AgentRF\metadata\intake-63e104abd3ad4a2b83642d7c4f73fa0b\manifest.draft.csv`.
- Bộ mẫu gốc: `LAB_USER_HOME\Downloads\mau`.
- `examples/course_archive_inventory.csv` phải khớp chính xác 15 g1, 15 g2 và 30 mẫu lành về tên/size; byte được ràng buộc với SHA-256 của draft.
- Bộ thu thập `scripts/collect_windows_controls.ps1` chọn theo tên từ System32 của tiến trình Windows 64-bit, không chọn theo kết quả RF. Chỉ nhận 80 EXE khác hash, kích thước 1 byte đến 20 MiB, chữ ký `Valid` và tổ chức ký `Microsoft Corporation`. Nó kiểm hash trước/sau bước chữ ký và ghi cả ứng viên bị loại.
- Nếu không đủ 80, lệnh dừng và giữ audit; không tự hạ điều kiện chữ ký. Chữ ký được kiểm bằng [Get-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature?view=powershell-5.1).

## Nhãn và nhóm nguồn

| Nhóm | Số | Nhãn | Domain | Origin |
|---|---:|---:|---|---|
| Dương mô phỏng g1/g2 theo GV | 30 | 1 | synthetic_lab | course_buoi02_positive_family |
| Lành MinGW theo GV | 30 | 0 | benign_lab | course_buoi02_mingw_benign |
| Đối chứng Windows của VM | 80 | 0 | windows_baseline | windows_vm_build_<build> |

Nhãn 1 là đáp án dương mô phỏng trong lab, không chứng minh nguồn dương là mã độc thực tế ngoài lab. Nhãn Windows là baseline vận hành có xác nhận nguồn và bằng chứng chữ ký, không phải đảm bảo tuyệt đối về tính lành.

`reviewer` là account đang chạy lệnh trong guest, có thời điểm duyệt UTC. `independent_review_status=pending` giữ rõ việc chưa có thành viên khác kiểm chéo.

## Đầu ra

Mỗi lần dùng một thư mục mới `C:\Lab\AgentRF\datasets\reviewed-<id>`. `scripts/prepare_reviewed_dataset.py` xác minh mọi nguồn trước khi copy, copy từ chính handle đã hash, kiểm hash bản sao và kiểm nguồn lần cuối trước khi xuất CSV reviewed.

```text
reviewed-<id>/
  audit/windows_candidate_audit.csv
  audit/windows_controls.json
  dataset/
    samples/course/<đường dẫn tương đối ban đầu>
    samples/windows/<tên EXE Windows>
    manifest.reviewed.csv
    e2_split.csv
    source_mapping.csv
    provenance.json
    summary.json
```

Data root là thư mục `dataset`, nên relative_path chứa tiền tố `samples/`. Bản gốc và draft được giữ nguyên. Lệnh không chạy mẫu, trích feature, học RF hoặc mở g2 trong parser PE.

Với seed 198 và hai nhóm lành này, E2 có **45 dev = 15 g1 + 30 lành lab**, **95 test = 15 g2 + 80 Windows**. Toàn bộ Windows là test. Tỷ lệ này do tách cả origin, không phải tỷ lệ chia file 80/20. Kết quả sau này cần nêu đồng thời khác biệt thế hệ dương và khác biệt nguồn âm, không gọi là kiểm định độc lập trên mã độc thực tế.

## Bằng chứng kiểm chức năng

Người điều phối chạy **175 test qua trong 28,48 giây**. Có 30 test helper copy/nhãn/nguồn, 2 test collector và 143 test trước đó. Collector được kiểm bằng Windows PowerShell 5.1 với byte fixture và chữ ký/CIM giả. Lần đầu gọi Get-FileHash vướng scope auto-import của Utility trên PowerShell 5.1; import module ở scope local giải quyết và hai test qua.

Toàn khối collector + Python helper + launcher cũng chạy trọn trên fixture60+80 và tạo đúng manifest140/split45+95. Người dùng sau đó đã gửi log chạy thành công trong guest lúc21:26; chi tiết ở [dataset guest](VM_REVIEWED_DATASET.md). Chưa có metricRF thật. Mẫu môn học hay System32 thật không được đọc/copy trên host trong bước này.
