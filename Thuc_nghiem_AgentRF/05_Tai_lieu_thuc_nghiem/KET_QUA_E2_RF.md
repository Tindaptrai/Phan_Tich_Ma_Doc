# Kết quả E2 của RF import candidate

Nguồn: attachment `LAB_LOG`, đồng hồ guest **25/11/2026 lúc 15:24:13**. Lượt chấm đã hoàn tất với exit code 0. Đây là kết quả so với nhãn manifest được duyệt theo nguồn của môn học; chưa có duyệt nhãn độc lập.

## Kết quả thực từ console

| Hạng mục | Giá trị |
|---|---|
| Model | rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2 |
| Schema / đặc trưng | features_v2_import_presence_v1; 21 gốc + 35 import presence |
| Threshold / vocabulary | 0.5; từ điển đã lưu, không fit lại |
| Test chọn / chấm / lỗi | 95 / 95 / 0 |
| Positive test | 15 synthetic_lab g2 theo nhãn môn học |
| Negative test | 80 windows_baseline |
| Coverage | Tổng, positive, negative đều 100% |
| TP / TN / FP / FN | 15 / 80 / 0 / 0 |
| Accuracy / Precision / Recall / F1 | 100% / 100% / 100% / 100% |
| FPR | 0/80 = 0% quan sát trên bộ này |
| Always-negative reference | 80/95 = 84.21%; đây là bộ đoán luôn lớp 0 |
| Peer label review | pending=140, independent_review_complete=false |
| Agent claim semantics | manual_review_required_not_evaluated_here |

Confusion matrix, hàng là nhãn manifest và cột là dự đoán:

| Nhãn thật \ dự đoán | Lớp 0 | Lớp 1 |
|---|---:|---:|
| Lớp 0 | 80 TN | 0 FP |
| Lớp 1 | 0 FN | 15 TP |

15/15 positive được dự đoán lớp 1, 80/80 Windows controls được dự đoán lớp 0; không có mẫu lỗi bị loại khỏi mẫu số. Các chỉ số console nhất quán về số học. Breakdown synthetic_lab chỉ có positive nên FPR của nhóm là N/A. Nhóm Windows chỉ có negative nên Precision/Recall/F1 của nhóm là N/A; accuracy nhóm 100% và FPR nhóm 0% vẫn có nghĩa theo mẫu số tương ứng.

## Diễn giải được phép

> Trên bộ E2 cố định của môn học gồm 95 tệp (15 mẫu mô phỏng g2 và 80 tệp Windows đối chứng), RF 56 đặc trưng đạt Accuracy, Precision, Recall và F1 bằng 100%, với 0 FP, 0 FN và coverage 100%, theo nhãn manifest đã duyệt. Kết quả này đo chuyển thế hệ trong cùng nguồn lab kết hợp thay đổi nguồn lớp lành; chưa xác lập hiệu quả phát hiện mã độc ngoài lab.

Giới hạn cần trình bày cùng kết quả:

- g1 train và g2 test chia sẻ nguồn positive. Đây không phải phép thử trên họ mã độc độc lập.
- Trong test, nhãn trùng với nguồn/miền: toàn bộ positive từ mẫu synthetic của GV; toàn bộ negative từ Windows. RF có thể khai thác dấu hiệu compiler/runtime/template/nguồn. Kết quả 100% không chứng minh có rò rỉ, cũng không loại bỏ được thiên lệch này.
- DEV đã được dùng thích nghi trong giai đoạn chọn import representation; không biến DEV estimates thành kiểm định độc lập.
- Nhãn nguồn đã duyệt bởi người dùng, nhưng 140 hồ sơ vẫn chưa hoàn tất peer review độc lập. Freeze không xác nhận ground truth.
- Điểm RF chưa hiệu chỉnh thành xác suất mã độc thực tế; 0 FP quan sát trên 80 negative không đảm bảo FPR tương lai bằng 0.
- Đây là điểm của RF. Hai lượt Agent DEV trước đã cho thấy nhận định SLM vượt bằng chứng; RF F1 không chấm chất lượng diễn giải của Agent.

Baseline21 DEV CV accuracy 84.44% và candidate test accuracy 100% thuộc các cohort/quy trình khác nhau; không dùng hiệu số đó để tuyên bố cải tiến có kiểm soát. Always-negative 84.21% là tham chiếu đơn giản trên cùng 95 test, không phải RF baseline21 đã chấm holdout.

## Truy nguyên và bảo toàn

- Release: `C:\Lab\AgentRF\runs\candidate-release-b345b8f1f6934c58b97fa75c1c13908d\release.json`, SHA-256 `166315595bb3b035677c3f7a1e310ed90542de4948e3fb9e5027cd7154ce7159`.
- Evaluation: `C:\Lab\AgentRF\runs\candidate-release-b345b8f1f6934c58b97fa75c1c13908d\test-evaluation\evaluation.json`, SHA-256 `b40340c95c67e26512d157a97352505b19917b83afdf130189d0bb7d659b3b49`.
- Full stdout/stderr: prefix `test-console-4cc0e0fe3d804879b1f5e40eab035d14` trong cùng release directory.
- Original model/sidecar, split, config/code/runtime được evaluator đối chiếu trước và sau lượt chấm theo luồng đã kiểm. Không nạp SLM, fit lại RF/từ điển hoặc thực thi EXE trong lượt này.

**95 mẫu E2 đã được sử dụng.** Giữ nguyên model, ngưỡng, vocabulary, split và thư mục attempt; không tinh chỉnh theo kết quả này rồi gọi một lần chấm lại là test mới. Những kiểm tra tiếp theo trên cùng bộ phải được ghi là hậu kiểm/diagnostic.

## Đối chiếu saved report, không replay

Khối `PROJECT_ROOT\outputs\DOI_CHIEU_KET_QUA_95_TEST_DA_LUU.txt` đọc release/evaluation JSON, sidecar/split metadata, observations JSONL và hash file đã khóa. Không đọc tệp EXE, deserialize model hoặc gọi predict/tool/API. Kiểm 95 ID/hash test duy nhất và không overlap train; nhãn/nguồn/domain; score/ngưỡng; observation so với report; tính lại confusion matrix, coverage, breakdown và N/A reasons.

Kết luận nếu qua chỉ là `saved_e2_consistency_passed`: nhất quán của bằng chứng đã lưu và số học, không độc lập xác nhận nhãn hoặc tái tạo RF prediction. TXT SHA-256 `45ff8e4c07a9a5ae9f8d7cc151fe9eeabcaebde03d13c8c06142642cee93916d`.

Kiểm host: PS5 AST và nguyên block qua với metadata fixture; sáu ca valid/sai decision/sai nhãn/observation trùng/sai metric/report đổi hash được nhận hoặc từ chối đúng. Fixture dùng bytes không phải joblib và không tạo source EXE. Evidence `runs/saved_e2_audit_qa_49f936a7e0a44fbbab2ef6b857ac390e/verification_summary.json`. Core RF/Agent không đổi; không chạy lại full suite cho diagnostic metadata này.

### Audit guest đã qua

Người dùng gửi kết quả `saved_e2_consistency_passed` ngày 25/11/2026; [bản chép nguyên JSON](evidence/e2_consistency_reported_20261125.json) được lưu làm evidence báo cáo. JSON không có timestamp chạy, không suy thêm giờ thực hiện.

- Xác minh đủ 95 prediction và 95 observation; không trùng ID/SHA-256 với 45 train.
- Labels/source/domain/ngưỡng, report/JSONL và phép tính lại khớp: TP15/TN80/FP0/FN0, Accuracy/Precision/Recall/F1=1, FPR=0.
- Record SHA166315... và evaluation SHAb403... khớp bản đã ghi; observations SHA-256 `fcf0861331645b4df3e5792c6216daad936880acf83fc1a97a62245339ea01a4`.
- Audit không mở source EXE, deserialize model hoặc replay prediction. Không trùng ID/hash chỉ xác nhận phân tách theo danh tính; không loại bỏ tương đồng template/nguồn g1/g2 hoặc chứng thực nhãn độc lập.
- Peer review vẫn pending140. Kết luận đúng phạm vi: bằng chứng đã lưu và số học nhất quán.

Phần thực nghiệm RF theo protocol E2 và hậu kiểm saved evidence **đã hoàn tất**. Không đồng nghĩa toàn bộ đồ án/đánh giá ngữ nghĩa Agent đã hoàn tất.

Mốc tiếp theo sau audit là bảo toàn kết quả, đưa vào báo cáo/demo và khai báo cách chấm Agent riêng. Không tiếp tục tối ưu RF trên E2 đã dùng.
