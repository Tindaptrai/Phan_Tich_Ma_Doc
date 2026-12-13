# AgentRF Desktop v1.9 · Phân tích tĩnh một tệp EXE

Bản cập nhật này dành cho FLARE VM đã có AgentRF v1.8, bộ Ollama CPU và mô hình RF của môn học. Nếu cài từ kho GitHub trên máy sạch, làm theo [hướng dẫn cho giảng viên](../README.md#cài-trên-máy-giảng-viên).

## Cài một lần trong FLARE VM

1. Đóng ứng dụng cũ và giải nén toàn bộ `AgentRF_v1_9_FLARE_VM.zip` vào thư mục mới trong máy ảo.
2. Nhấp chuột phải vào `CAI_DAT.cmd` và chọn **Run as administrator**. Giữ nguyên thư mục `goi` bên cạnh tệp này. Trình cài kiểm tra gói, tạo thư mục riêng và mở ứng dụng.
3. Từ lần sau, mở **AgentRF - Phan tich EXE v1.9** trên Desktop. Windows có thể yêu cầu quyền quản trị để đọc mô hình của phòng lab. Shortcut v1.8 và các báo cáo cũ vẫn còn nguyên.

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

Class0/Class1 và RF score là đầu ra của RF cố định. Class0 chưa xác nhận tệp an toàn; Class1 chưa xác nhận nhãn mã độc thực tế. Score không phải xác suất mã độc đã hiệu chuẩn. Mức100% trong E2 cũ chỉ áp dụng cohort95 tệp lab đã công bố.

**Vòng chạy hoàn tất** cho biết các bước thực thi đã xong. **Cần duyệt kết luận** cho biết bằng chứng còn hạn chế hoặc có dấu hiệu cần phân tích thêm. Hai trạng thái này được hiển thị riêng. Ví dụ, DIE báo protector1 thì vẫn có thể hoàn tất vòng gọi công cụ nhưng cần xem xét dấu hiệu bảo vệ; không đổi RFclass0 thành nhãn mã độc bằng quy tắc đó.

Model tự chọn công cụ từ inventory đã cấu hình. Khi DIE khả dụng, phải thử DIE trước kết thúc; nếu DIE báo packer/protector, cần thử thêm một công cụ khác khi có. Không lặp lại tool hoặc tự retry để tìm câu trả lời đẹp hơn. Công cụ thiếu/lỗi và Unknown được giữ là hạn chế bằng chứng.

Phát hiện cuối do model chọn từ danh mục các số đo đã thu được, rồi được trình bày bằng mẫu câu cố định có nguồn. Bước kết luận phải chọn mọi mục bắt buộc, gồm RF và các kết quả công cụ thành công. Khi model chọn một công cụ phân tích hợp lệ cùng các mã bằng chứng hiện có, bộ điều phối chỉ chuyển mẫu đã chọn cho công cụ và ghi các mã dư trong audit. Một ý định kết luận đi kèm lựa chọn công cụ được ghi nhận và dùng lý do phân tích cố định. Nếu sai cấu trúc hoặc chọn bằng chứng không hợp lệ, lượt đó được giữ để kiểm tra và tab **Nhận định Agent** hiện bước lỗi khi chưa có nhận định.

Agent dùng mẫu câu từ các phép đo đã lưu. Nhận định của Agent về FLOSS hoặc capa ghi trạng thái công cụ và việc lưu đầu ra. Tên protector/.NET và thông tin DIE trong phần đánh giá được trích từ JSON công cụ đã lưu và ghi rõ là kết quả do DIE báo. Đánh giá nhãn mã độc cần bằng chứng độc lập.

## Báo cáo và truy nguyên

Trong chế độ **Agent + công cụ**, tab **IOC / ATT&CK / YARA** hiển thị SHA-256, IOC ứng viên kèm nguồn trích, các giả thuyết MITRE ATT&CK có dấu hiệu tĩnh hỗ trợ và bản nháp luật. Nếu khâu chuẩn bị Ollama gặp lỗi sau khi trích xuất, tab vẫn hiện bằng chứng đã lưu và trạng thái Agent chưa chọn bản tóm tắt. Giả thuyết diễn giải các chuỗi và import đo được trong EXE. Hành vi xảy ra khi chạy cần bằng chứng động riêng.

Sau vòng gọi công cụ, app tổng hợp thêm gợi ý ATT&CK từ JSON tĩnh của capa khi SHA-256 trong JSON khớp mẫu. Mỗi mục ghi mã kỹ thuật, tên luật đã khớp, số lần khớp và mã quan sát capa. Gợi ý và trạng thái cảnh báo được lưu ở `threat_evidence.capa` và hiển thị trong tab. Báo cáo lưu phạm vi tĩnh và giới hạn khi công cụ có cảnh báo hoặc kết quả chỉ đọc được một phần. [Định dạng kết quả capa 9.4.0](https://github.com/mandiant/capa/blob/v9.4.0/capa/render/result_document.py)

Agent nhận bản tóm tắt gồm số IOC ứng viên, mã ATT&CK và phạm vi luật. Báo cáo ghi Agent đã chọn mục bằng chứng hay chưa. Phần IOC đầy đủ và luật lưu cục bộ. `yara_draft.yar` có luật SHA-256 cho đúng mẫu, kèm luật dựa trên tổ hợp dấu hiệu tĩnh nếu đạt điều kiện. Gói này chỉ xuất bản nháp. Trước khi đưa luật vào sử dụng, kiểm luật với dữ liệu đối chứng và xem lại các trường hợp báo nhầm.

Ô **YARA · Bản nháp** cho xem nội dung luật ở chế độ chỉ đọc và hiện đường dẫn khi có tệp `.yar`. Nút **Xuất báo cáo…** xuất bản nháp cùng JSON và Markdown khi luật đã được lưu.

Desktop result v2 có assessment và agent_policy; model RF, direct prediction và báo cáo core giữ nguyên nguồn riêng. Artifact RF gốc vẫn ghi candidate_not_frozen, còn external release ghi frozen_for_course_e2. Đây là hai trạng thái khác phạm vi, không được sửa metadata gốc để đồng nhất tên.

File grounded_actions.jsonl lưu từng request, lựa chọn fact ID, kết quả kiểm cấu trúc và phản hồi provider gốc có giới hạn, kể cả lượt bị bác. Phản hồi gốc được mã hóa base64 để giữ bytes; các phát hiện hiển thị không được gọi là nguyên văn câu trả lời tự do của SLM. File này được export cùng report/trace. Báo cáo v1 cũ vẫn là raw claims cần người duyệt, không được đổi nhãn thành đã kiểm chứng.

GUI/service/backend/assessment nằm ngoài src/agent_rf. RF/schema56/threshold/vocabulary, release, data split và kết quả E2 đã dùng giữ nguyên. Bản sửa không huấn luyện lại RF và không chứng minh hiệu quả phát hiện ngoài lab. Kiểm phần mềm trên host chỉ dùng PE dựng vô hại, artifact tổng hợp và HTTP/analyzer giả; kết quả chạy bản mới trong guest được ghi riêng khi người dùng cung cấp.
