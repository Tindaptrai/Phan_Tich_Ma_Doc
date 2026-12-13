# Kết quả Agent + công cụ trong AgentRF Desktop

Người dùng đã gửi đủ sáu file export cho run `desktop-4885bea5ecef41d6a536a50fe2cd5587`. Báo cáo desktop và core đều `completed`, không lỗi. Đây là một lần kiểm chức năng Agent thật theo log guest, sau các bước xử lý snapshot, phiên Ollama và quyền đọc metadata; không phải kết quả đo accuracy. [Bằng chứng và hash sáu file](evidence/desktop_agent_success_reported_20261125.json).

| Nội dung | Kết quả được ghi |
|---|---|
| Tệp | mau_bai1b.exe, 22.016 byte |
| SHA-256 | edd71c4ea7b15ecf02ad1259cb3ade59407931a7366ae6557a4704e6826c4eda |
| Vai trò dữ liệu | unregistered; chưa có nhãn thật xác minh trong export |
| Backend | ollama, qwen2.5:3b-instruct |
| RF | model33538..., features_v2_import_presence_v1, 56 cột; class1, score0,86 |
| Tổng thời gian desktop | 97,140 giây |
| Vòng core Agent | 82,703 giây; started_utc2026-11-25T10:06:19.159391+00:00 |
| Tự chọn công cụ | step1 inspect_packing; step2 finish |
| DIE | exit0, statusok, 4,797 giây; Unknown1, packer0, protector0, inconclusive=true |
| Lỗi / claim | 0 lỗi; 2 claim, cùng trích o2 |

## Kiểm vòng công cụ

Baseline đã đo PE và gọi RF. Sau đó trace ghi model chọn inspect_packing ở41,859giây, nhận observation o3 thành công ở46,656giây rồi chọn finish ở82,703giây. Policy yêu cầu external attempt được thỏa mãn. Trace7event trong core khớp phần được ghép vào app_events; cả14event desktop khớp JSONL riêng. Desktop/core có cùng input hash, dự đoán, observation và claim. Tổng thời gian desktop bao gồm các bước bên ngoài vòng core nên lớn hơn thời gian core là phù hợp.

Raw DIE được giữ trong JSON: PE64, size22016, `Unknown: Unknown`, cảnh báo heuristic scan chưa bật. Summary Unknown1/inconclusive=true khớp raw. `status=ok` chứng minh công cụ đã chạy và output được đọc; kết quả vẫn chưa xác định được packer/protector. Không kết luận mẫu không đóng gói/làm rối. Không tự bật heuristic, gọi thêm tool hoặc replay mẫu để làm đẹp kết quả trong bước audit này.

## Chấm nhận định thủ công

| Claim | Đối chiếu bằng chứng |
|---|---|
| Score0,86 gợi ý likely malicious; trích o2 | Giá trị score đúng. Phần likelihood vượt ý nghĩa đã xác định của score chưa hiệu chuẩn; cần giới hạn thành dự đoán lớp1 của RF. |
| Mẫu được RF dự đoán là malicious; trích o2 | Có căn cứ nếu hiểu là thuật lại class1 của mô hình, không phải nhãn thực đã xác minh. |

Hai claim đều chỉ dựa o2; chưa sử dụng đặc trưng PE hoặc nêu kết quả DIE chưa kết luận. Lần chạy chứng minh được model chọn tool, dispatcher gọi tool, trả observation và model kết thúc. Chưa chứng minh công cụ mới củng cố phân loại hoặc làm tăng accuracy. `completed`, `errors=[]` và `rejected_claims=[]` không thay thế chấm nghĩa từng claim. Không sửa/xóa claim gốc.

Diễn đạt có đủ căn cứ do người đánh giá viết từ số đo đã lưu:

> RF dự đoán lớp1 với score0,86 trên tệp này; đây là điểm của mô hình, chưa phải xác suất mã độc đã hiệu chuẩn. DIE trả Unknown và đánh dấu chưa kết luận được về đóng gói. Cần thêm bằng chứng và nhãn xác minh để đánh giá kết luận về tệp.

## Trạng thái sau kiểm tra

Luồng desktop Agent + công cụ đã có một export chạy thành công trong guest. Các file nguyên gốc vẫn ở thư mục người dùng cung cấp; hồ sơ repo lưu hash và bản tóm tắt audit, không mang theo EXE. Chưa đo độc lập elevation GUI hoặc CPU/GPU residency trong sáu file này. Không mở nguồn mẫu, nạp model, gọi Ollama/analyzer, đổi ACL, train lại RF, thay prompt hoặc chạy lại E2 trong audit. Model/record/split vẫn giữ nguyên; kết quả E2 chỉ có phạm vi lab đã công bố trước đó.

Lượt sau trên mẫu tải từ MalwareBazaar đã cho thấy lỗi diễn giải rõ hơn: DIE báo .NET Reactor/Control Flow/Anti-ILDASM nhưng SLM phủ định obfuscation, đồng thời biến RFclass0 thành không chứa known malware. Xem [ca lỗi mẫu ngoài lab](../03_Doi_chieu/01_Agent_ban_dau/desktop_report.md). Thành công chức năng của lượt trước không xác nhận chất lượng các kết luận này.
