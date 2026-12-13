# AgentRF · Phát hiện mã độc trong tệp EXE bằng Random Forest

Đồ án môn Phân tích mã độc. AgentRF đọc cấu trúc tệp PE, trích đặc trưng và dùng Random Forest để phân loại. Trong chế độ **Agent + công cụ**, mô hình Qwen chạy qua Ollama chọn công cụ phân tích tĩnh và các bằng chứng cần đưa vào báo cáo. Ứng dụng không thực thi tệp EXE đầu vào.

[Đọc báo cáo Agent v1.8](Thuc_nghiem_AgentRF/01_Agent_v1.8/desktop_report.md) · [Xem kết quả E2](Thuc_nghiem_AgentRF/05_Tai_lieu_thuc_nghiem/KET_QUA_E2_RF.md) · [Chạy demo](#demo)

## Đọc kết quả

| Phép đo | Số tệp | TP | FP | TN | FN | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Kiểm định chéo trên DEV với 21 đặc trưng PE | 45 | 11 | 3 | 27 | 4 | 75,86% |
| Kiểm thử E2 với mô hình đã khóa, 56 đặc trưng | 95 | 15 | 0 | 80 | 0 | 100% |

Bản E2 dùng 21 đặc trưng PE và 35 biến nhị phân cho biết sự hiện diện của các mục nhập DLL/API. Nhóm huấn luyện mô hình trên 45 tệp DEV và giữ ngưỡng phân loại 0,5 khi chấm E2.

**Phạm vi kết quả.** Tập E2 gồm 15 mẫu mô phỏng cùng nguồn với nhóm mẫu dương trong DEV và 80 tệp Windows đối chứng. Hai hàng trong bảng dùng hai tập dữ liệu khác nhau nên chưa thể quy mức chênh lệch F1 cho riêng 35 đặc trưng bổ sung. Nhóm chưa duyệt nhãn độc lập. Kết quả 95/95 chỉ áp dụng cho nhãn của bộ E2 và chưa cho biết khả năng phát hiện mã độc ngoài phòng lab.

### Một trường hợp cần xem xét

Khi phân tích một tệp .NET ngoài bộ E2, RF dự đoán lớp 0 với điểm 0,115. DiE nhận diện .NET Reactor. Agent gọi thêm capa và chọn năm nhận định có tham chiếu bằng chứng. Ứng dụng giữ trạng thái `needs_review` để người phân tích xem xét. Điểm RF chưa được hiệu chuẩn thành xác suất mã độc.

- [Báo cáo có bằng chứng](Thuc_nghiem_AgentRF/01_Agent_v1.8/desktop_report.json), [nhật ký hành động](Thuc_nghiem_AgentRF/01_Agent_v1.8/core/agent_trace.jsonl) và [bản nháp luật YARA](Thuc_nghiem_AgentRF/01_Agent_v1.8/yara_draft.yar). Luật này nhận diện đúng tệp theo SHA-256.
- [Các lần đối chiếu](Thuc_nghiem_AgentRF/03_Doi_chieu) và [13 ca kiểm thử giả lập](Thuc_nghiem_AgentRF/04_Kiem_thu_gia_lap) được lưu riêng. Các ca giả lập kiểm tra cách phần mềm xử lý lỗi.

## Demo

Trên Windows, mở PowerShell tại thư mục gốc của kho mã. Các lệnh sau dùng Python 3.12 và tạo dữ liệu tổng hợp cục bộ.

```powershell
py -3.12 -m venv .venv
$Python = '.\.venv\Scripts\python.exe'
& $Python -m pip install -r requirements.lock
& $Python -m pip install -e . --no-deps
& $Python -m agent_rf demo --output runs/demo
```

Mở `runs/demo` để xem kết quả. Mỗi lần chạy tiếp theo cần một thư mục đầu ra mới. Demo dùng bộ điều phối theo kịch bản và dữ liệu tổng hợp, cho phép kiểm tra luồng xử lý mà không cần Ollama hoặc mẫu mã độc.

```powershell
& $Python -m agent_rf --help
& $Python -m pytest -q
```

Bản Desktop trong FLARE VM cần cấu hình cục bộ, mô hình RF đã huấn luyện và các công cụ tương ứng. Chế độ Agent dùng Qwen2.5 3B qua Ollama CPU. Kho công khai chỉ cung cấp mã nguồn, cấu hình mẫu và minh chứng. Mẫu EXE, tệp mô hình, bộ cài và tài liệu có thông tin sinh viên được giữ riêng.

## Mã nguồn và minh chứng

| Thành phần | Nội dung |
|---|---|
| [src/agent_rf](src/agent_rf) | Trích đặc trưng, huấn luyện, chấm điểm và điều phối công cụ |
| [desktop_app](desktop_app) | Giao diện Windows, kiểm tra bằng chứng, IOC, giả thuyết MITRE ATT&CK và luật YARA đề xuất |
| [scripts](scripts) và [tests](tests) | Chuẩn bị thí nghiệm, đối chiếu báo cáo và kiểm thử |
| [config](config) và [examples](examples) | Cấu hình mẫu và ví dụ danh mục dữ liệu |
| [docs](docs) | Hướng dẫn cho môi trường phòng lab và quy trình khóa mô hình |
| [Thuc_nghiem_AgentRF](Thuc_nghiem_AgentRF) | 73 tệp gồm báo cáo, nhật ký, dữ liệu E2 và bảng kết quả |

Để xem bảng tra cứu 95 mẫu, tải kho bằng **Code → Download ZIP**, giải nén rồi mở [Xem_ket_qua.html](Thuc_nghiem_AgentRF/Xem_ket_qua.html) bằng trình duyệt.

Ba tệp E2 gồm [bản ghi mô hình](Thuc_nghiem_AgentRF/02_Random_Forest/04_E2_goc/release.json), [kết quả dự đoán](Thuc_nghiem_AgentRF/02_Random_Forest/04_E2_goc/test-evaluation/evaluation.json) và [nhật ký từng mẫu](Thuc_nghiem_AgentRF/02_Random_Forest/04_E2_goc/test-evaluation/observations.jsonl) giữ nguyên mã SHA-256 đã đối chiếu. Một số báo cáo khác đã ẩn thông tin tài khoản, đường dẫn riêng và địa chỉ liên hệ. [Danh sách SHA-256](Thuc_nghiem_AgentRF/SHA256SUMS.txt) áp dụng cho bản công khai. Các mã băm lịch sử trong nhật ký áp dụng cho bản gốc của từng lượt chạy.
