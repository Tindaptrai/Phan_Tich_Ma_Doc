# Phân tích tĩnh tệp EXE với Agent điều phối công cụ và bộ phân loại Random Forest

**AgentRF v2.1 · EMBER2024** | [Kết quả chi tiết](KET_QUA_EMBER2024.md) · [Nhật ký quyết định của Agent](ember21/live_demo.json) · [Bản dự phòng v2.0](https://github.com/Tindaptrai/Phan_Tich_Ma_Doc/tree/8a49b5068408beebd5d2fb006b40d7b8079fee07)

Random Forest chấm điểm và phân loại dựa trên 355 đặc trưng tĩnh. Mô hình 250 cây đã huấn luyện trên 18.000 bản ghi có sẵn trong kho. Trên 4.000 bản ghi kiểm thử ở những tuần sau, RF đạt **F1 91,60%**, bỏ sót 179 mẫu và báo nhầm 155 mẫu. Đây là phép đo trên vector từ một tập con cân bằng của EMBER2024.

Agent dùng Qwen2.5 3B Instruct qua Ollama để chọn công cụ, đọc quan sát rồi chọn tiếp hoặc dừng theo chính sách của ứng dụng. Ở lượt minh họa, sau khi DiE trả về Unknown, Agent có thể dừng nhưng đã chọn capa rồi FLOSS. Ứng dụng kiểm tra mã bằng chứng và lập năm nhận định tiếng Việt. Điểm RF vẫn là 0,446933. Một lượt này chỉ kiểm tra chức năng điều phối.

## Chạy từ GitHub trên Windows x64

Chuẩn bị Python 3.12 x64 có Tk và Python Launcher cùng Git trên máy ảo sạch. Mở PowerShell trong thư mục làm việc có quyền ghi. Cần Internet để cài thư viện lần đầu nếu chưa có wheelhouse.

~~~powershell
git clone https://github.com/Tindaptrai/Phan_Tich_Ma_Doc.git AgentRF21
Set-Location .\AgentRF21
.\CAI_DAT.cmd
.\run.bat
~~~

Để sử dụng **Agent + công cụ**, đóng giao diện và thực hiện bước chuẩn bị bên dưới trên VM sạch. Khi đã kiểm tra xong, cô lập VM trước khi phân tích tệp nghi độc. Chế độ **RF nhanh** có thể dùng riêng sau khi cài thư viện. Kho chứa các vector số và mô hình đã chốt. Không có mẫu EXE gốc, bộ cài Ollama, Qwen hay các công cụ bên thứ ba.

## Dùng bản ZIP ngoại tuyến với FLARE VM đã có v2.0

Các bước sau dành cho bản đã đóng gói kèm wheelhouse riêng. Tệp ZIP tải từ GitHub dùng cách cài trực tuyến ở trên.

1. Đóng cửa sổ AgentRF cũ. Giải nén toàn bộ ZIP sang một thư mục mới, ví dụ `C:\Lab\AgentRF21`. Giữ nguyên thư mục và shortcut v2.0. Không chép đè `C:\Lab\AgentRF`.
2. Mở thư mục có `CAI_DAT.cmd`, chạy tệp này một lần bằng tài khoản dùng FLARE VM. Cần Windows x64, Python 3.12 x64 với Tk và Python Launcher. Trình cài dùng các wheel trong gói, tạo môi trường .venv riêng và chạy kiểm tra RF. Không cần quyền quản trị nếu thư mục cho phép ghi.
3. Khi thấy “RF ready”, mở `run.bat`. Kiểm tra tiêu đề “AgentRF v2.1 · EMBER2024”. Chọn EXE tối đa 20 MiB rồi bấm **Phân tích**. Ứng dụng hỗ trợ EXE PE32/PE32+ Windows GUI hoặc CUI, loại DLL và ảnh hệ thống. Tệp mô phỏng ở video cũ thiếu cờ EXE và subsystem. Dùng bài kiểm tra kèm bản 2.1 để thử dữ liệu mô phỏng mới.
4. Để thử Qwen với tệp chỉ có tiêu đề và dữ liệu, chạy `KIEM_TRA_AGENT.cmd`. Kiểm tra workflow là completed, số nhận định lớn hơn 0 và danh sách errors rỗng. Trạng thái đánh giá có thể là needs_review nếu DiE chưa nhận diện đầy đủ.
5. Với tệp cần phân tích, xem **Tổng quan** và **Đặc trưng PE** trước. Chế độ **Agent + công cụ** bổ sung các tab **Công cụ**, **Nhận định Agent**, **IOC / ATT&CK / YARA** và **Sự kiện / Trace**. Phân tích mẫu nghi độc trong VM cô lập. Phần mềm chỉ đọc mẫu.

Ứng dụng lưu báo cáo trong `%LOCALAPPDATA%\AgentRF\EMBER21\runs`. Mô hình, mã và báo cáo v2.0 vẫn ở vị trí cũ. Muốn quay lại bản cũ, đóng v2.1 và dùng shortcut v2.0.

## Phụ thuộc của chế độ Agent

Cả hai cách cài đều dùng mô hình RF của bản phát hành. Qwen, Ollama, DiE, capa và FLOSS được dùng lại từ môi trường VM, không được đóng kèm. RF nhanh hoạt động độc lập. Trình khởi chạy ưu tiên bộ Ollama CPU của lần cài v2.0 tại `C:\Lab\AgentRF\ollama-cpu-kit-9af854af141e4f028cb54e658e4142d7` khi có thư mục này. Với máy khác, dùng bộ portable trong `%USERPROFILE%\AgentRF_Offline` hoặc Ollama có chữ ký hợp lệ và đúng phiên bản model được ghim. Công cụ phân tích dùng đường dẫn trong `config/agent.ollama.schema.cpu.example.json` hoặc bản portable đã xác minh.

Nếu cài mới hoàn toàn, chuẩn bị trên một VM sạch có Internet trước khi đưa mẫu vào. Trong PowerShell ở thư mục đã giải nén, dùng lệnh sau để tải phụ thuộc Agent còn thiếu và chạy kiểm tra bằng tệp giả lập.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -Agent
```

## Kiểm chứng ngoại tuyến

Sau khi cài, mở PowerShell trong thư mục ứng dụng và chọn lệnh phù hợp. Lệnh thứ nhất chấm lại các vector. Lệnh thứ hai huấn luyện lại trong bộ nhớ với cấu hình đã chốt. Lệnh cuối thử 7 ca tích hợp v2.1. Không có lệnh nào ghi đè mô hình đang dùng.

```powershell
& .\.venv\Scripts\python.exe .\ember21\verify.py
& .\.venv\Scripts\python.exe .\ember21\verify.py --refit
& .\.venv\Scripts\python.exe -m pytest .\tests\test_ember21.py -q
```

## Cấu trúc

- `ember_model/` chứa mô hình, thông tin phiên bản, bảng chia tập, kết quả kiểm thử và ma trận float32 nén. Thứ tự cột theo feature_names trong freeze.json. Thứ tự hàng fit và val theo development.csv, hàng test theo test.csv.
- `desktop_app/agent_rf_desktop/ember_features.py` chuyển JSONL hoặc PE thành 355 đặc trưng. Các phép đo PE của Agent có vai trò riêng. Chẳng hạn, RF dùng chuỗi 5 byte trở lên theo EMBER, bộ đo cũ dùng ngưỡng 6 byte.
- `ember21/` lưu mã lấy dữ liệu, chọn mẫu, huấn luyện, xác thực, báo cáo và nhật ký rút gọn. Các hàm trong `src/agent_rf/` được giữ nguyên theo bản môn học. Vòng Agent v2.1 thay bộ dự đoán trong ember_loop.py và có kiểm thử đồng bộ với vòng điều phối cũ.
- `run.bat` dùng `scripts/ember_desktop.py`. Lệnh demo cũ của gói agent_rf chỉ dành cho dữ liệu mô phỏng của phiên bản trước.
- Bộ kiểm thử chấm mô hình trên dữ liệu vector từ [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024). Nguồn [joyce8/EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024) công bố giấy phép Apache-2.0. Các bản ghi đã được lọc, chọn mẫu và chuyển thành đặc trưng cho đồ án. Chỉ nạp mô hình đã xác minh từ gói tin cậy.


Thuc_nghiem_AgentRF/ và course_model/ lưu kết quả môn học các phiên bản trước. Thí nghiệm v2.1 dùng ember_model/ và ember21/. Trang [bảng kết quả](ember21/results.html) có thể mở cục bộ sau khi clone.
