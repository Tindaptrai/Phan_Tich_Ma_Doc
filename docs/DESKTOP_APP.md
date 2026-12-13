# AgentRF Desktop v1.8 — phân tích tĩnh một EXE

> Ghi chú về môi trường môn học. Các bước cài đặt bên dưới dành cho máy ảo đã có gói nội bộ và mô hình đã huấn luyện. Để thử từ mã nguồn công khai, xem [hướng dẫn chạy demo](../README.md#demo).


Ứng dụng Windows chạy trong FLARE VM, dùng Python/Tkinter, RF đã khóa và Qwen2.5 3B qua Ollama CPU. Đầu vào là một tệp EXE tối đa 20 MiB; ứng dụng đọc snapshot riêng và không thực thi mẫu. Mỗi lần tạo run mới, giữ nguyên báo cáo cũ.

## Cài và mở

Chép ZIP v1.8 vào `C:\Lab\AgentRF` trong FLARE VM. Dán toàn bộ khối TXT đi kèm vào PowerShell Run as Administrator. Installer xác minh gói và release, tạo thư mục và shortcut mới rồi mở ứng dụng.

Mở lại bằng shortcut **AgentRF - Phan tich EXE v1.8**. Sau khi kiểm pin gói, launcher yêu cầu nâng quyền qua UAC khi cần để đọc model có quyền truy cập hạn chế. Xác nhận cửa sổ UAC của Windows để mở app. Hủy yêu cầu sẽ kết thúc lần mở đó. Quyền file/model được giữ nguyên.

## Phân tích một tệp

1. Chọn EXE trong VM.
2. Chọn **RF nhanh** để lấy đặc trưng và đầu ra RF, hoặc **Agent + công cụ** để model chọn công cụ bổ sung.
3. Bấm **Phân tích** và chờ hoàn tất. CPU có thể mất vài phút. Khi đang chạy, ứng dụng khóa nút tạo lượt mới.
4. Mở **IOC / ATT&CK / YARA** để đọc dấu vân tay, IOC ứng viên, ánh xạ tĩnh và luật đề xuất. Tab **Đánh giá bằng chứng** ghi trạng thái Agent và các lý do cần xem xét.
5. Mở thư mục báo cáo hoặc xuất JSON, Markdown, JSONL và bản nháp YARA nếu có. Export chỉ mang báo cáo, không kèm EXE hoặc joblib.

RF nhanh không gọi Ollama. **Agent + công cụ** dùng phiên Ollama CPU riêng tại `127.0.0.1:11435` và dùng bộ runtime/model offline đã cài trong FLARE VM. Phiên Ollama thông thường vẫn có thể lắng nghe trên `11434`. Helper xác minh PID, đường dẫn, thời điểm khởi chạy và model của phiên riêng trước khi app gọi Ollama. Nếu `11435` có tiến trình khác, helper báo lỗi và app giữ nhật ký chuẩn bị trong thư mục của lượt chạy.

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
