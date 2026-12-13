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

## Cài trên máy giảng viên

Dùng **Windows x64, Python 3.12 x64 có Tk và Python Launcher**. Nên chuẩn bị trên máy ảo sạch có kết nối mạng, sau đó ngắt mạng trước khi đưa mẫu vào. Chạy PowerShell từ thư mục muốn lưu dự án.

```powershell
git clone https://github.com/Tindaptrai/Phan_Tich_Ma_Doc.git
cd Phan_Tich_Ma_Doc
```

### Demo

Lệnh sau tạo môi trường riêng trong `.venv`, chạy thử với một tệp PE chỉ có dữ liệu và ghi báo cáo vào `runs/demo-...`. Demo sử dụng bộ điều phối theo kịch bản và huấn luyện RF trên dữ liệu tổng hợp. Không cần Ollama hay mẫu EXE của môn học.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -Demo
```

### Phân tích một tệp bằng mô hình E2

**Bản hiện tại cần gói model do nhóm cung cấp.** Ba tệp trong hồ sơ E2 chỉ chứa bản ghi và kết quả chấm, chưa chứa các cây quyết định. Đặt ZIP sáu tệp `AgentRF_Model_E2_*.zip` ở Desktop của máy ảo rồi chạy lệnh sau. Giữ ZIP gốc ở ngoài kho mã vì biên bản và danh sách mẫu có thể chứa thông tin cá nhân.

```powershell
$Zip = Get-ChildItem -LiteralPath ([Environment]::GetFolderPath('DesktopDirectory')) -File -Filter 'AgentRF_Model_E2_*.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $Zip) { throw 'Thieu goi AgentRF_Model_E2 tren Desktop.' }
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -ModelZip $Zip.FullName
if ($LASTEXITCODE -eq 0) { .\run.bat }
```

Sau lần cài đầu, mở lại bằng `run.bat`. Chọn **RF nhanh** để phân tích tĩnh với 56 đặc trưng. Mở **Tổng quan** để xem điểm và **Đặc trưng PE** để xem phép đo. Bộ cài kiểm tra các mã SHA-256 đã khóa trước khi nạp tệp joblib, đối chiếu cả 200 cây và chấm thử một PE tổng hợp.

### Agent với Ollama CPU và công cụ

Sau khi cài RF, dùng tùy chọn sau trong máy ảo còn sạch và đang có Internet. Nếu đã cài bộ công cụ, trình cài sẽ tìm DiE, capa và FLOSS tại các đường dẫn FLARE VM quen thuộc. Nếu thiếu, trình cài tải gói chính thức và đối chiếu SHA-256. Trên máy chưa có Ollama và Qwen, lần đầu có thể tải khoảng 3,7 GB.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -Agent
if ($LASTEXITCODE -eq 0) { .\run.bat }
```

Chọn **Agent + công cụ** sau khi có thông báo xác minh Ollama. Phiên CPU dùng Qwen2.5 3B, địa chỉ riêng `127.0.0.1:11435`. Ứng dụng không dừng dịch vụ khác đang dùng cổng. Các bản quét nằm tại `%LOCALAPPDATA%\AgentRF\CourseDesktop\runs`. Khi chia sẻ kết quả, chỉ xuất báo cáo từ giao diện. Thư mục chạy có thể chứa bản sao tệp đầu vào.

- Tùy chọn `-Wheelhouse <đường dẫn>` cài từ thư mục wheel cục bộ có đủ thư viện trong `requirements.lock`, setuptools 84.2.1 và wheel 0.48.0. Tùy chọn này chỉ áp dụng cho thư viện Python.
- [Chi tiết đóng gói và kiểm tra mô hình](course_model/README.md). [Hướng dẫn Desktop trong môi trường gốc](docs/DESKTOP_APP.md) mô tả bản cài trước đây của nhóm.
- Kiểm thử mã nguồn sau khi cài bằng `.\.venv\Scripts\python.exe -m pytest -q`. Không đưa mẫu EXE, Word, PowerPoint hoặc gói ZIP gốc lên kho công khai.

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
