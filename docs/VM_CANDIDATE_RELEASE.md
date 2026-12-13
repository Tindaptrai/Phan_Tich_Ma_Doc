# Đóng băng và chuẩn bị chấm RF candidate trong FLARE VM

> Ghi chú về môi trường môn học. Các bước cài đặt bên dưới dành cho máy ảo đã có gói nội bộ và mô hình đã huấn luyện. Để thử từ mã nguồn công khai, xem [hướng dẫn chạy demo](../README.md#demo).


Giai đoạn này khóa RF 21+35 import đã huấn luyện, không thay model hoặc từ điển. Joblib/sidecar gốc vẫn mang status `candidate_not_frozen`; record bên ngoài xác định đúng phiên bản đã khóa cho phép đánh giá E2. Việc khóa không xác nhận nhãn độc lập, độ hiệu chỉnh score hoặc độ đúng của lời giải thích SLM.

**Mốc guest 25/11/2026 lúc 15:16:57:** [Stage 1 đã tạo hồ sơ khóa thành công](../Thuc_nghiem_AgentRF/05_Tai_lieu_thuc_nghiem/VM_CANDIDATE_RELEASE_READY.md), đúng model/module, existing_modules_modified=0, held_out_sources_opened=0 và pending peer review=140. Khối chấm Stage 2 đã pin đúng record path/hash; metric 95 test còn chờ. Các dòng chờ Stage 1 ở phần kiểm host bên dưới là lịch sử trước log mới này.

## Giai đoạn 1: chuẩn bị không đọc mẫu

Chép ZIP `AgentRF_candidate_release_20261123.zip` vào `C:\Lab\AgentRF` trong FLARE VM. Mở `PROJECT_ROOT\outputs\CHUAN_BI_DONG_BANG_RF_CANDIDATE.txt` trên máy thật, dán toàn bộ vào PowerShell trong VM. Khối kiểm ZIP/member, chỉ thêm module release mới sau khi kiểm hash các module đang dùng; không thay Agent/backend/prompt/model. Phiên Ollama không cần được khởi động cho bước RF này.

Readiness kiểm hash model/JSON trước nạp joblib, đọc metadata split, đối chiếu 45 DEV train với provenance và kế hoạch E2. Không stat/resolve/open đường dẫn mẫu. Record khóa model/JSON/split/config/audit, feature order/vocabulary/threshold và mã nguồn/thư viện. Dữ liệu vẫn là 15 g2 positive và 80 Windows baseline cho test; pending peer review được công khai, không đổi CSV hoặc tự tạo người duyệt.

Output mới `C:\Lab\AgentRF\runs\candidate-release-<guid>` có `release.json` cùng đường dẫn/hash record trong console. Gửi JSON đó vào chat để đối chiếu readiness. Launcher giai đoạn 1 không gọi giai đoạn 2.

## Giai đoạn 2: một lượt chấm RF riêng

Package có `02_CHAM_TEST_RF.ps1`, chỉ chạy khi truyền record path/hash đúng và switch `-IncludeTest`. Evaluator kiểm lại record, package/runtime/config/model/split trước đọc bất kỳ source nào, rồi dành thư mục `test-evaluation` một lần. Thư mục còn lại khi lỗi hoặc ngắt là bằng chứng lượt đã bắt đầu, không xóa để chạy lại như test mới.

Chấm đúng 95 test bằng extractor hiện có và từ điển trong RF, không fit thêm, gọi SLM hoặc analyzer. Mỗi mẫu được chấm hoặc ghi lỗi; báo coverage tổng/theo lớp, TP/FP/TN/FN, precision/recall/F1/FPR/accuracy trên mẫu chấm được, mẫu số và breakdown. Không coi lỗi parse/hash/path là dự đoán lành. Luôn nêu shared-origin g1→g2, benign-source shift, synthetic positives và adaptive DEV reuse. So sánh baseline CV với test candidate không phải so sánh hai model trên cùng holdout; chưa có phép so sánh đó trong gói này.

Agent đã qua hai kiểm chức năng DEV, còn nhận định tự do cần duyệt thủ công theo [audit](DANH_GIA_HAI_VONG_AGENT.md). RF test không đo độ đúng của SLM. Một phép chấm Agent held-out cần khai báo riêng mẫu/lặp/cách chấm trước khi chạy; không chọn lần trả lời đẹp nhất hoặc tự tính RF F1 thành điểm Agent.

## Kiểm chứng và trạng thái

Task core đã qua 29 kiểm tập trung trong 20,10 giây. Có RED cho module thiếu, nguồn Windows test sai miền và khoảng trống giữa kiểm hash/nạp joblib; GREEN kiểm byte model/JSON đã xác minh trước deserialization, metadata-only readiness, provenance và fixed-vocabulary prediction. Báo cáo nội bộ `.superpowers/candidate-release/task-1-report.md`.

Root chạy nguyên Stage 1 PowerShell 5 với bản sao mã nguồn và artifact PE vô hại: chuẩn bị thành công khi thư mục source test không tồn tại, 140 pending peer review vẫn được công khai. Installer idempotent; thay module/core bị giữ nguyên và từ chối. CLI và Stage 2 thiếu opt-in đều dừng trước test. Với 95 đường dẫn không tồn tại trong fixture, evaluator ghi 95 lỗi/coverage 0/accuracy N/A, CLI exit 1; lần chấm thứ hai bị từ chối, mọi input giữ nguyên. Evidence `runs/candidate_release_package_qa_37f7af5842e34abeb34d1ca2c77591f0/verification_summary.json`. Launcher và hai stage đều qua PS5 AST; module payload khớp source đã kiểm SHA `6621d488be7dcf48462f6241f2264e9ed80dd9d2df7ca9993ed1a356e7d2d23f`.

Root full suite **444 passed trong 222,35 giây**, exit 0, `runs/pytest_candidate_release_full_20261123`. Rà độc lập xác nhận spec PASS/quality PASS; CLI lỗi coverage trả nonzero và installer publish nguyên tử đã được kiểm. Gói cuối được kiểm CRC/SHA/member và nguồn đã test trước giao launcher. Kết quả freeze/readiness thật trong guest và metric 95 test chưa có. Tất cả kiểm host dùng PE dựng vô hại và artifact tổng hợp, không chạy mẫu môn học, Ollama hoặc analyzer thật.
