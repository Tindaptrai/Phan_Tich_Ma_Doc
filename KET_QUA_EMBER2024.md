# AgentRF v2.1 · Phân loại tĩnh EXE với EMBER2024

**Random Forest đạt F1 91,60% trên 4.000 bản ghi kiểm thử ở các tuần sau giai đoạn huấn luyện và xác thực.** Trong 2.000 mẫu mang nhãn mã độc, mô hình nhận ra 1.821 và bỏ sót 179. Trong 2.000 mẫu đối chứng, mô hình báo nhầm 155. Các con số này đo riêng RF theo nhãn của EMBER2024.

## 1. Dữ liệu và cách chia

Nguồn gốc là [EMBER2024 của FutureComputing4AI](https://github.com/FutureComputing4AI/EMBER2024) và [bản dữ liệu cố định của joyce8 trên Hugging Face](https://huggingface.co/datasets/joyce8/EMBER2024/tree/3d23efef7c0f0b702c5024400cfff4c3744a3832). Nhóm lấy bảng đặc trưng tĩnh công khai từ các kho Win32, Win64 và Dot_Net. Không tải tệp EXE gốc của tập dữ liệu. Giữ nguyên trường label của nguồn, với 1 là mẫu được gán nhãn mã độc, 0 là đối chứng. Nhóm chưa xác minh độc lập từng nhãn.

| Tập | Khoảng ngày gửi lần đầu (UTC) | Win32 | Win64 | .NET | Nhãn 0 | Nhãn 1 | Tổng |
|---|---|---:|---:|---:|---:|---:|---:|
| Huấn luyện | 24/09/2023 – 03/08/2024 | 7.200 | 6.120 | 4.680 | 9.000 | 9.000 | 18.000 |
| Xác thực | 25/08/2024 – 21/09/2024 | 800 | 680 | 520 | 1.000 | 1.000 | 2.000 |
| Kiểm thử | 22/09/2024 – 14/12/2024 | 1.600 | 1.360 | 1.040 | 2.000 | 2.000 | 4.000 |
| Tổng | 16 tuần được chọn | 9.600 | 8.160 | 6.240 | 12.000 | 12.000 | 24.000 |

Nhóm chọn các tuần 0, 5, 10, 15, 20, 25, 30, 35, 40 và 44 cho huấn luyện, tuần 48 và 51 cho xác thực, tuần 52, 56, 60 và 63 cho kiểm thử. Mỗi tuần chỉ lấy phần đầu dữ liệu nén của từng nhóm, tối đa 18 MiB với Win32 hoặc Win64 và 10 MiB với .NET. Chỉ đọc các dòng JSON đầy đủ. Đây là tập con có chủ đích, có thể chịu ảnh hưởng của thứ tự bản ghi. Các tệp *_chunks.json lưu vị trí và SHA-256 của từng đoạn đã dùng.

Bộ lọc giữ PE32 hoặc PE32+ có cờ EXECUTABLE_IMAGE, subsystem Windows GUI hoặc CUI, có section và kích thước tối đa 20 MiB. Loại DLL, ảnh hệ thống và mã băm lặp. Dữ liệu mô tả cấu trúc PE, không xác nhận phần mở rộng của từng tệp gốc. Chọn theo thứ tự băm xác định trong từng nhóm và nhãn. Tất cả 24.000 SHA-256 đều khác nhau. Không có vector 355 chiều trùng hoàn toàn giữa tập kiểm thử và hai tập trước. Biến thể cùng họ vẫn có thể xuất hiện ở cả hai phía.

## 2. Phân công giữa mô hình và Agent

- **RF** sử dụng 355 đặc trưng số gồm 34 trường tiêu đề và kích thước, 15 trường thư mục dữ liệu, 32 trường về section và phần nối thêm, 13 thống kê nhập hàm, 3 thống kê chuỗi và 258 thống kê byte. Tên tệp, mã băm, thời điểm gửi, nhãn, họ mã độc, tỷ lệ phát hiện và đầu ra capa đều bị loại khỏi đầu vào RF.
- **Agent** tiếp tục dùng 21 phép đo PE của hệ thống cũ làm bằng chứng quan sát, tiếp nhận kết quả RF và gọi công cụ. Qwen qua Ollama chọn hành động và mã bằng chứng theo danh sách được phép. Ứng dụng kiểm tra mã và tổng hợp nhận định tiếng Việt. Agent giữ nguyên dự đoán RF.
- Khi mở một EXE, ứng dụng tính các trường từ bản sao chỉ đọc bằng pefile rồi dùng cùng hàm tạo vector như khi học từ JSONL. 4.000 bản ghi kiểm thử đánh giá quá trình chấm vector. Vì không có các EXE gốc tương ứng, nhóm chưa đối chiếu toàn bộ quá trình đọc byte với từng bản ghi công khai.

## 3. Chọn và cố định mô hình

Cả bốn lần thử dùng cùng tập xác thực, hạt giống 198 và ngưỡng 0,5. Nhóm chọn cấu hình có F1 lớp 1 cao nhất. 10.000 mẫu ban đầu nằm trong tập huấn luyện mở rộng. Các thử nghiệm này dùng chung dữ liệu nên không phải bốn phép đo độc lập.

| Số dòng học | Số cây | Số đặc trưng xét tại mỗi nút | Số mẫu tối thiểu tại lá | F1 xác thực |
|---:|---:|---|---:|---:|
| 10.000 | 200 | Căn bậc hai | 1 | 90,59% |
| 10.000 | 250 | 24% | 2 | 91,11% |
| 18.000 | 200 | Căn bậc hai | 1 | 91,50% |
| **18.000** | **250** | **24%** | **2** | **92,19%** |

Mô hình cuối có mã `rf-ember21-279fcd6576058920`. Hồ sơ [freeze.json](ember_model/freeze.json) được ghi trước khi tải các tuần kiểm thử. Không huấn luyện lại trên tập xác thực hay tinh chỉnh theo lỗi kiểm thử. Điểm RF là đầu ra mô hình chưa hiệu chuẩn.

## 4. Kết quả kiểm thử theo thời gian

| Nhãn EMBER2024 | Dự đoán 0 | Dự đoán 1 |
|---|---:|---:|
| Đối chứng (0) | 1.845 | 155 |
| Mã độc (1) | 179 | 1.821 |

| Nhóm | Số mẫu | Accuracy | Precision | Recall | F1 | Tỷ lệ báo nhầm |
|---|---:|---:|---:|---:|---:|---:|
| Win32 | 1.600 | 91,56% | 92,68% | 90,25% | 91,45% | 7,13% |
| Win64 | 1.360 | 92,43% | 93,00% | 91,76% | 92,38% | 6,91% |
| .NET | 1.040 | 90,77% | 90,30% | 91,35% | 90,82% | 9,81% |
| **Toàn bộ** | **4.000** | **91,65%** | **92,16%** | **91,05%** | **91,60%** | **7,75%** |

ROC-AUC đạt 0,9726. Nhóm .NET có tỷ lệ báo nhầm cao nhất, với 51 trong 520 tệp đối chứng. Khi triển khai với tỷ lệ mã độc thấp hơn 50%, tỷ lệ cảnh báo đúng có thể thấp hơn kết quả trên. Cần đánh giá thêm trên tệp có nguồn khác và họ mã độc độc lập. Không dùng chênh lệch giữa 95/95 của v2.0 và kết quả này để kết luận mô hình nào tốt hơn. Hai bộ đo khác nhau về nhãn, thời gian và loại dữ liệu.

## 5. Kiểm tra vòng Agent

Trong một lần chạy trên Windows bằng CPU, Qwen2.5 3B Instruct qua Ollama phân tích PE mô phỏng 1 KiB chỉ chứa tiêu đề và dữ liệu, không có mã thực thi. Cả hai chế độ đều cho điểm RF 0,446933 và lớp 0. Agent gọi DiE, capa, FLOSS rồi chọn kết thúc. Bốn lựa chọn đều được chấp nhận và có 5 nhận định kèm nguồn. Lượt Agent kéo dài 103,188 giây. DiE trả về Unknown nên vòng điều phối đã hoàn tất nhưng trạng thái đánh giá tệp vẫn cần xem xét.

Đây là phép thử chức năng trên một tệp. Để đo hiệu quả của Agent cần chấm số nhận định đúng, thiếu và sai theo đáp án, đồng thời so với kịch bản công cụ cố định trên cùng các tệp. Không dùng F1 của RF để đại diện cho Agent.

## 6. Tệp đối chiếu

- [Bảng phân chia dữ liệu](ember_model/development.csv) và [điểm từng mẫu kiểm thử](ember_model/test.csv)
- [Chỉ số kiểm thử](ember_model/evaluation.json) và [lượt Agent đã rút gọn](ember21/live_demo.json)
- [Mã tái kiểm tra](ember21/verify.py) và [bộ trích đặc trưng](desktop_app/agent_rf_desktop/ember_features.py)

Từ thư mục ứng dụng đã cài, chạy `.\.venv\Scripts\python.exe ember21\verify.py` để tính lại dự đoán từ các vector lưu sẵn. Thêm `--refit` để huấn luyện lại trong bộ nhớ và đối chiếu kết quả. Lệnh không thay mô hình của ứng dụng.
