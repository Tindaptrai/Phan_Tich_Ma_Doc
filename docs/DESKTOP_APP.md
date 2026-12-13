# AgentRF Desktop v2.0 · Phân tích tĩnh một tệp EXE

Bản cập nhật này dành cho FLARE VM đã có AgentRF v1.8 hoặc v1.9, bộ Ollama CPU và mô hình RF của môn học. Nếu cài từ kho GitHub trên máy sạch, làm theo [hướng dẫn cho giảng viên](../README.md#cài-trên-máy-giảng-viên).

## Cài một lần trong FLARE VM

1. Đóng ứng dụng cũ và giải nén toàn bộ `AgentRF_v2_0_FLARE_VM.zip` vào thư mục mới trong máy ảo.
2. Nhấp chuột phải vào `CAI_DAT.cmd` và chọn **Run as administrator**. Giữ nguyên thư mục `goi` bên cạnh tệp này. Trình cài kiểm tra gói, tạo thư mục riêng và mở ứng dụng.
3. Từ lần sau, mở **AgentRF - Phan tich EXE v2.0** trên Desktop. Windows có thể yêu cầu quyền quản trị để đọc mô hình của phòng lab. Shortcut cũ và các báo cáo cũ vẫn còn nguyên.

## Tự kiểm tra phiên Ollama

Dưới **Agent + công cụ**, ứng dụng hiện trạng thái phiên khi mở. Bước này chạy nền, chưa gọi Qwen hay đọc tệp mẫu. Có thể chọn tệp ngay.

- **Đã lưu phiên cũ** nghĩa là ứng dụng xác minh phiên đã kết thúc và lưu bản ghi dự phòng trong bộ Ollama. Khi phân tích, ứng dụng sẽ chuẩn bị phiên mới nếu cần.
- **Đã tìm thấy phiên** nghĩa là ứng dụng giữ lại bản ghi để xác minh đầy đủ khi phân tích.
- **Kiểm tra lại khi phân tích** nghĩa là chưa thể xác minh phiên ngay. Chọn **Agent + công cụ** như bình thường. Ứng dụng giữ nguyên tiến trình chưa xác minh và có thể dùng cổng dự phòng.

Nếu có lỗi ở bước `prepare_agent`, mở **Sự kiện / Trace** và xem `logs/prepare_agent.stderr.log` trong thư mục lượt chạy. Không cần xóa tệp phiên, dừng tiến trình bằng PID hoặc chạy script khôi phục trước mỗi lần mở.

## Phân tích một tệp

1. Chọn EXE trong VM.
2. Chọn **RF nhanh** để lấy đặc trưng và đầu ra RF, hoặc **Agent + công cụ** để model chọn công cụ bổ sung.
3. Bấm **Phân tích** và chờ hoàn tất. CPU có thể mất vài phút. Khi đang chạy, ứng dụng khóa nút tạo lượt mới.
4. Mở **IOC / ATT&CK / YARA** để đọc dấu vân tay, IOC ứng viên, ánh xạ tĩnh và luật đề xuất. Tab **Đánh giá bằng chứng** ghi trạng thái Agent và các lý do cần xem xét.
5. Mở thư mục báo cáo hoặc xuất JSON, Markdown, JSONL và bản nháp YARA nếu có. Export chỉ mang báo cáo, không kèm EXE hoặc joblib.

RF nhanh hoạt động độc lập. Khi chọn **Agent + công cụ**, ứng dụng kiểm tra lại bộ Ollama, tiến trình, cổng cục bộ và mô hình. Cổng chính là `11435`. Nếu phiên không lắng nghe nhưng chưa xác minh được đã kết thúc, ứng dụng có thể dùng `21435` hoặc `31435` trên `127.0.0.1`. Nếu phát hiện dịch vụ lạ đang lắng nghe trên cổng chính, bản FLARE dừng bước chuẩn bị và ghi nhật ký. Ứng dụng giữ nguyên Ollama mặc định trên `11434`.

Ollama có thể tạo cache GGUF trong `models\metadata` khi đọc blob. Helper chấp nhận cache JSON mang đúng tên một blob đã kiểm SHA-256 và tệp tạm có tên do Ollama dùng trong thư mục đó. Runtime, model manifest và blob tiếp tục được đối chiếu với manifest của bộ offline. [Mã nguồn cache GGUF của Ollama v0.40.17](https://github.com/ollama/ollama/blob/v0.40.17/server/gguf_metadata.go#L94-L166)

## Đọc kết quả

1. Mở **Nhận định Agent**. Đọc kết luận ngắn và bước kiểm tra tiếp theo, rồi xem phần đối chiếu. Ví dụ, RF có thể chọn Class 0 cho một tệp có rất ít hàm nhập, trong khi capa vẫn nhận diện các khả năng từ mã tĩnh. Cần kiểm tra ngữ cảnh của luật khớp trước khi kết luận.
2. Chọn **Xem JSON gốc** để xem danh sách nhận định do mô hình chọn cùng mã bằng chứng. Nút **Xem nhận định** đưa bạn về bản tiếng Việt. Các mã như `o2` hoặc `o3:packing` trỏ tới quan sát. Các mục như `input.known_role` trỏ tới trường trong `desktop_report.json`.
3. Mở **Công cụ** để xem trạng thái và đầu ra, **IOC / ATT&CK / YARA** để kiểm tra chỉ báo và luật nháp, **Sự kiện / Trace** để theo dõi thứ tự hành động. Khi xuất, đọc phần đầu của `desktop_report.md` hoặc trường `agent_report` trong `desktop_report.json`.

**Vòng chạy hoàn tất** cho biết mô hình đã chọn bằng chứng hợp lệ. **Cần duyệt kết luận** cho biết vẫn còn giới hạn, chẳng hạn DiE chưa nhận diện được loại đóng gói. Hai trạng thái có thể xuất hiện cùng nhau. Nếu Ollama chưa chạy hoặc mô hình chưa kết thúc hợp lệ, phần tổng hợp tự động được ghi rõ là chưa có kết luận của Agent. Khi kiểm tra tính toàn vẹn thất bại, ứng dụng không tạo kết luận từ số đo đó.

### Giải thích điểm RF

RF dùng 56 đặc trưng với ngưỡng 0,500 cho lớp 1. Class 0 là nhóm đối chứng, Class 1 là nhóm mô phỏng mã độc trong bài thực nghiệm. Điểm RF chưa được hiệu chuẩn thành xác suất nhiễm mã độc. Kết quả 95/95 chỉ áp dụng cho bộ kiểm thử E2 của phòng lab.

Ứng dụng tính tỷ lệ lớp 1 trung bình tại gốc của 200 cây. Trên đường đi của tệp trong mỗi cây, ứng dụng lấy chênh lệch tỷ lệ lớp 1 giữa nút con và nút cha, rồi cộng theo nhóm đặc trưng và chia cho số cây. Giao diện hiển thị tối đa ba nhóm có thay đổi tuyệt đối lớn nhất. Trường `agent_report.rf_explanation` lưu đủ các nhóm. Tổng điểm gốc và mọi thay đổi phải khớp điểm RF trong sai số tuyệt đối 1e-12. Nếu không khớp, giao diện giữ nguyên dự đoán và bỏ phần phân rã.

Phân rã này mô tả đường đi của riêng tệp đang xem. Các đặc trưng có thể tương quan với nhau hoặc phản ánh công cụ biên dịch. Mức đóng góp chưa chứng minh nguyên nhân hay hành vi độc hại.

### Vai trò của mô hình và ứng dụng

Qwen chọn công cụ và mã bằng chứng trong danh mục giới hạn. Khi có DiE, Agent cần thử DiE trước khi kết thúc. Nếu có dấu hiệu đóng gói và còn công cụ khác, Agent cần thử thêm một công cụ. Kết quả lỗi hoặc chưa xác định được giữ nguyên. Bước kết thúc yêu cầu mọi mục bắt buộc, gồm RF và kết quả công cụ thành công.

AgentRF tổng hợp tiếng Việt từ các phép đo đã lưu. Sau vòng Agent, ứng dụng đối chiếu kết quả capa gắn với đúng SHA-256, thống kê các nhóm chuỗi FLOSS đọc được và so sánh với kết quả RF, DiE và PE. Phần diễn giải do ứng dụng tạo được tách khỏi danh sách nhận định gốc của mô hình. Các gợi ý MITRE ATT&CK mô tả khả năng tĩnh. Giới hạn này vẫn áp dụng cả khi vòng Agent hoàn tất.

## Báo cáo và truy nguyên

Trong chế độ **Agent + công cụ**, tab **IOC / ATT&CK / YARA** hiển thị SHA-256, IOC ứng viên kèm nguồn trích, các giả thuyết MITRE ATT&CK có dấu hiệu tĩnh hỗ trợ và bản nháp luật. Nếu khâu chuẩn bị Ollama gặp lỗi sau khi trích xuất, tab vẫn hiện bằng chứng đã lưu và trạng thái Agent chưa chọn bản tóm tắt. Giả thuyết diễn giải các chuỗi và import đo được trong EXE. Hành vi xảy ra khi chạy cần bằng chứng động riêng.

Sau vòng gọi công cụ, ứng dụng tổng hợp thêm gợi ý ATT&CK từ JSON tĩnh của capa 9.4.0 hoặc 10.0.0 khi SHA-256 trong JSON khớp mẫu. Mỗi mục ghi mã kỹ thuật, tên luật đã khớp, số lần khớp và mã quan sát capa. Gợi ý và trạng thái cảnh báo được lưu ở `threat_evidence.capa` và hiển thị trong tab. Báo cáo lưu phạm vi tĩnh và giới hạn khi công cụ có cảnh báo hoặc kết quả chỉ đọc được một phần. [Định dạng kết quả capa 9.4.0](https://github.com/mandiant/capa/blob/v9.4.0/capa/render/result_document.py)

Agent nhận bản tóm tắt gồm số IOC ứng viên, mã ATT&CK và phạm vi luật. Báo cáo ghi Agent đã chọn mục bằng chứng hay chưa. Phần IOC đầy đủ và luật lưu cục bộ. `yara_draft.yar` có luật SHA-256 cho đúng mẫu, kèm luật dựa trên tổ hợp dấu hiệu tĩnh nếu đạt điều kiện. Gói này chỉ xuất bản nháp. Trước khi đưa luật vào sử dụng, kiểm luật với dữ liệu đối chứng và xem lại các trường hợp báo nhầm.

Ô **YARA · Bản nháp** cho xem nội dung luật ở chế độ chỉ đọc và hiện đường dẫn khi có tệp `.yar`. Nút **Xuất báo cáo…** xuất bản nháp cùng JSON và Markdown khi luật đã được lưu.

Desktop result v2 có assessment và agent_policy; model RF, direct prediction và báo cáo core giữ nguyên nguồn riêng. Artifact RF gốc vẫn ghi candidate_not_frozen, còn external release ghi frozen_for_course_e2. Đây là hai trạng thái khác phạm vi, không được sửa metadata gốc để đồng nhất tên.

File grounded_actions.jsonl lưu từng request, lựa chọn fact ID, kết quả kiểm cấu trúc và phản hồi provider gốc có giới hạn, kể cả lượt bị bác. Phản hồi gốc được mã hóa base64 để giữ bytes; các phát hiện hiển thị không được gọi là nguyên văn câu trả lời tự do của SLM. File này được export cùng report/trace. Báo cáo v1 cũ vẫn là raw claims cần người duyệt, không được đổi nhãn thành đã kiểm chứng.

Bản v2.0 chỉ cập nhật lớp ứng dụng. Mô hình, 56 đặc trưng, ngưỡng, danh sách hàm nhập, phân chia dữ liệu và kết quả E2 được giữ nguyên. Bản cập nhật không huấn luyện lại RF. Kiểm thử chức năng của giao diện và báo cáo chưa đo độ chính xác trên mã độc ngoài bộ dữ liệu môn học.
