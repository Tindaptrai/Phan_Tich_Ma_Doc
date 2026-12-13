# AgentRF · Phát hiện mã độc trong tệp EXE bằng Random Forest

Đồ án môn Phân tích mã độc. AgentRF đọc cấu trúc tệp PE, trích đặc trưng và dùng Random Forest để phân loại. Trong chế độ **Agent + công cụ**, mô hình Qwen chạy qua Ollama chọn công cụ phân tích tĩnh và các bằng chứng cần đưa vào báo cáo. Ứng dụng không thực thi tệp EXE đầu vào.

[Đọc báo cáo Agent v1.8](Thuc_nghiem_AgentRF/01_Agent_v1.8/desktop_report.md) · [Xem kết quả E2](Thuc_nghiem_AgentRF/05_Tai_lieu_thuc_nghiem/KET_QUA_E2_RF.md) · [Cài và chạy Agent](#chạy-đầy-đủ-với-agent)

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

Kho đã có [mô hình RF đã huấn luyện](course_model/README.md), metadata và danh sách chia tập đã ẩn tên người duyệt. Bộ cài tạo cấu hình theo đường dẫn của máy hiện tại. **Không cần ZIP riêng hay huấn luyện lại.**

Chuẩn bị Git, Windows x64 và Python 3.12 x64 có Tk và Python Launcher (`py`). Dùng PowerShell trên máy ảo sạch, có Internet lúc chuẩn bị môi trường. Sau khi cài thành công, ngắt mạng ngoài trước khi đưa mẫu vào máy ảo. Ollama chỉ lắng nghe trên `127.0.0.1`. Nếu Windows giữ riêng cổng 11435 hoặc cổng đã có dịch vụ khác, bộ cài thử lần lượt 21435 và 31435. Ứng dụng xác minh phiên Ollama trước khi gửi yêu cầu.

### Chạy đầy đủ với Agent

```powershell
git clone https://github.com/Tindaptrai/Phan_Tich_Ma_Doc.git
if ($LASTEXITCODE -ne 0) { throw 'Clone failed' }
Set-Location -LiteralPath .\Phan_Tich_Ma_Doc
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -Agent
if ($LASTEXITCODE -eq 0) { .\run.bat }
```

Lần đầu, trong môi trường chưa cài Ollama, Qwen và các công cụ, bộ cài có thể tải khoảng 3,7 GB. Tùy chọn `-Agent` cũng cài RF. Trình cài tìm DiE, capa và FLOSS theo cấu hình FLARE VM, tải các gói còn thiếu và đối chiếu SHA-256. Các gói bổ sung nằm trong `%USERPROFILE%\AgentRF_Offline`.

1. Chọn một tệp EXE tối đa 20 MiB trong máy ảo.
2. Chọn **Agent + công cụ**, bấm **Phân tích**, sau đó xem **Nhận định Agent** và **Sự kiện / Trace**. Qwen2.5 3B dùng CPU nên có thể mất vài phút.
3. Những lần sau, mở `run.bat` từ thư mục dự án. Chỉ xuất báo cáo bằng chức năng trên giao diện. Thư mục chạy tại `%LOCALAPPDATA%\AgentRF\CourseDesktop\runs` có thể chứa bản sao tệp đầu vào.

### Đọc nhận định trong AgentRF v2.0

Mở **Nhận định Agent** để xem kết luận tiếng Việt, việc cần kiểm tra tiếp, giải thích điểm RF trên từng tệp và đối chiếu với công cụ. Chọn **Xem JSON gốc** để đối chiếu danh sách nhận định do mô hình chọn. Khi xuất báo cáo, phần tiếng Việt nằm ngay đầu `desktop_report.md`. [Cách đọc nguồn bằng chứng và điểm RF](docs/DESKTOP_APP.md#đọc-kết-quả).

### Phiên Ollama

Khi mở ứng dụng, AgentRF kiểm tra phiên cũ trong nền. Nếu xác minh được phiên đã kết thúc, ứng dụng lưu lại bản ghi cũ. Khi bấm **Phân tích** ở chế độ Agent, ứng dụng kiểm tra lại tiến trình và cổng trước khi dùng Qwen. Bạn có thể mở RF nhanh ngay cả khi Ollama chưa sẵn sàng.

Đối với máy ảo đã cài bản đóng gói v1.8 hoặc v1.9, xem [cách cập nhật FLARE VM](docs/DESKTOP_APP.md#cài-một-lần-trong-flare-vm). Cập nhật mã nguồn của bản clone và cài gói trong VM là hai thao tác riêng.

### Chỉ chạy RF

Sau khi clone, mở PowerShell trong thư mục dự án và chạy hai dòng sau nếu chỉ cần mô hình 56 đặc trưng. Chế độ này không yêu cầu Ollama.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1
if ($LASTEXITCODE -eq 0) { .\run.bat }
```

Chọn **RF nhanh** để xem lớp dự đoán, điểm RF và đặc trưng PE. Bộ cài xác minh SHA-256 trước khi nạp mô hình, đối chiếu từng cây trong 200 cây và thử trên một PE tổng hợp.

### Demo

`powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -Demo` kiểm tra luồng CLI với dữ liệu tổng hợp và bộ điều phối theo kịch bản. Kết quả nằm ở `runs/demo-...`. Lệnh demo này tạo mô hình thử riêng, không đo độ chính xác trên E2.

- Có thể dùng `-Wheelhouse <đường dẫn>` cho các thư viện Python trong `requirements.lock`, setuptools 84.2.1 và wheel 0.48.0. Các gói Ollama, Qwen và công cụ phân tích cần được chuẩn bị riêng khi cài ngoại tuyến.
- Kiểm tra riêng model đi kèm bằng `.\.venv\Scripts\python.exe -I scripts\course_desktop.py --check`. Chạy kiểm thử bằng `.\.venv\Scripts\python.exe -m pytest -q`.
- [Cách kiểm tra và chuyển model sang máy khác](course_model/README.md) và [tài liệu giao diện ở môi trường gốc](docs/DESKTOP_APP.md).

## Mã nguồn và minh chứng

| Thành phần | Nội dung |
|---|---|
| [course_model](course_model) | Mô hình Random Forest E2, metadata và danh mục chia tập công khai |
| [src/agent_rf](src/agent_rf) | Trích đặc trưng, huấn luyện, chấm điểm và điều phối công cụ |
| [desktop_app](desktop_app) | Giao diện Windows, kiểm tra bằng chứng, IOC, giả thuyết MITRE ATT&CK và luật YARA đề xuất |
| [scripts](scripts) và [tests](tests) | Chuẩn bị thí nghiệm, đối chiếu báo cáo và kiểm thử |
| [config](config) và [examples](examples) | Cấu hình mẫu và ví dụ danh mục dữ liệu |
| [docs](docs) | Hướng dẫn cho môi trường phòng lab và quy trình khóa mô hình |
| [Thuc_nghiem_AgentRF](Thuc_nghiem_AgentRF) | 73 tệp gồm báo cáo, nhật ký, dữ liệu E2 và bảng kết quả |

Để xem bảng tra cứu 95 mẫu, tải kho bằng **Code → Download ZIP**, giải nén rồi mở [Xem_ket_qua.html](Thuc_nghiem_AgentRF/Xem_ket_qua.html) bằng trình duyệt.

Ba tệp E2 gồm [bản ghi mô hình](Thuc_nghiem_AgentRF/02_Random_Forest/04_E2_goc/release.json), [kết quả dự đoán](Thuc_nghiem_AgentRF/02_Random_Forest/04_E2_goc/test-evaluation/evaluation.json) và [nhật ký từng mẫu](Thuc_nghiem_AgentRF/02_Random_Forest/04_E2_goc/test-evaluation/observations.jsonl) giữ nguyên mã SHA-256 đã đối chiếu. Một số báo cáo khác đã ẩn thông tin tài khoản, đường dẫn riêng và địa chỉ liên hệ. [Danh sách SHA-256](Thuc_nghiem_AgentRF/SHA256SUMS.txt) áp dụng cho bản công khai. Các mã băm lịch sử trong nhật ký áp dụng cho bản gốc của từng lượt chạy.
