# Bằng chứng tĩnh trong AgentRF Desktop

Chế độ **Agent + công cụ** trích bằng chứng từ snapshot đã kiểm SHA-256. Báo cáo lưu giá trị, nguồn và offset khi có. SHA-256 nhận dạng đúng tệp. Các giá trị mạng hay registry đọc từ tệp được ghi là IOC ứng viên.

- Đối chiếu cặp dấu hiệu có liên quan để đề xuất giả thuyết ATT&CK. T1547.001 dựa trên import ghi giá trị registry và chuỗi đường dẫn Run/RunOnce. T1059.003 dựa trên import thực thi và dấu hiệu lệnh Windows Command Shell. Báo cáo ghi rõ phạm vi phân tích tĩnh.
- Đề xuất luật YARA nhận dạng đúng mẫu và luật mẫu hình tĩnh khi có đủ dấu hiệu. Luật mẫu hình cần được kiểm với mẫu cùng họ và tệp lành tính trước khi sử dụng. Xuất luật dưới dạng dữ liệu văn bản kèm báo cáo.
- Agent nhận bản tóm tắt số lượng, mã kỹ thuật và phạm vi luật. Bộ điều phối yêu cầu model chọn mục bằng chứng tĩnh khi kết thúc hợp lệ. Chuỗi trích xuất, giá trị IOC và mã nguồn luật lưu trong báo cáo cục bộ.

Thứ tự kiểm tra gồm trích xuất trên PE vô hại, kiểm cấu trúc yêu cầu/phản hồi Ollama bằng HTTP giả, kiểm xuất báo cáo, kiểm gói Windows và chạy xác nhận tiếp trong FLARE VM. Chế độ RF nhanh dùng luồng dự đoán và bộ trọng số hiện có. Báo cáo v2 cũ tiếp tục mở được.
