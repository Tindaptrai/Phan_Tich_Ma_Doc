# Hồ sơ khóa candidate đã tạo trong FLARE VM

**Cập nhật 25/11/2026 lúc 15:24:13:** [lượt E2 đã completed](KET_QUA_E2_RF.md), chấm đủ 95/95, lỗi0, TP15/TN80/FP0/FN0. Từ mốc này test đã được sử dụng; các số opened=0 dưới đây là trạng thái lịch sử lúc Stage 1. Không chạy lại lượt test.

Nguồn: console người dùng gửi, đồng hồ guest **25/11/2026 lúc 15:16:57**. Stage 1 hoàn tất, chưa có metric holdout.

| Hạng mục | Giá trị |
|---|---|
| Kit guest | C:\Lab\AgentRF\candidate-release-kit-5c00e57b3daf45ae878be228e7ffb710 |
| Module mới | candidate_evaluation.py, applied_new_module |
| Module SHA-256 | 6621d488be7dcf48462f6241f2264e9ed80dd9d2df7ca9993ed1a356e7d2d23f |
| Existing modules modified | 0 |
| Release status | frozen_for_course_e2 |
| Model ID | rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2 |
| Record | C:\Lab\AgentRF\runs\candidate-release-b345b8f1f6934c58b97fa75c1c13908d\release.json |
| Record SHA-256 | 166315595bb3b035677c3f7a1e310ed90542de4948e3fb9e5027cd7154ce7159 |
| Test source opened | 0 |
| Independent label review | pending=140; independent_review_complete=false |

Hồ sơ khóa phiên bản theo protocol E2, giữ nguyên bytes/status trong joblib/sidecar. Nhãn đã được duyệt theo nguồn ở bước trước vẫn được dùng; chưa có duyệt độc lập. Không biến trạng thái frozen thành xác nhận nhãn, calibration hoặc nghĩa của claim SLM.

## Lượt chấm RF đã khai báo trước

Khối `PROJECT_ROOT\outputs\CHAM_95_TEST_RF_DA_KHOA.txt` dùng đúng kit/record/hash ở trên. Manifest gói vẫn `af0f43b61e385f23da2d14a82d376bdd59247c27c90c715f292a04405987da85`; Stage 2 SHA `fde961936ac3da680846a5d6f63c9ea0fcb5ba1cec6910d7524e907f03023716`.

Khối kiểm ba checksum, từ chối nếu `test-evaluation` đã tồn tại, gọi Stage 2 một lần với opt-in. Stage 2/evaluator kiểm tiếp mọi input/code/runtime đã khóa trước đọc source. Không cài lại module, tạo release mới, đổi model/từ điển/threshold, gọi Ollama hoặc thực thi EXE. Đây là phân tích PE tĩnh và suy luận RF trên 95 test theo protocol đã khóa.

Full stdout/stderr của child PowerShell được lưu vào hai file mới trong release directory; child chạy hidden, chờ xong và lấy exit code. Nếu có `evaluation.json`, luôn in JSON gọn gồm counts/coverage/metrics/source/domain/pending-review/warnings và mười lỗi đầu (nếu có), kể cả exit code khác 0. Full per-row kết quả vẫn trong `test-evaluation/evaluation.json` và observations JSONL. Thiếu báo cáo thì in đường dẫn log/attempt và lỗi; không gán completed hoặc tự chạy lại.

## Kiểm khối vận hành

TXT SHA-256 `5ab13ea07ad11ae7ce68183fa2a96e16c58fb82535bda548df3188ac7354b0eb`. PS5 AST qua; năm ca child giả qua: thành công, partial report/exit1 vẫn in JSON, không có report, attempt đã tồn tại không launch, record đổi hash không launch. Evidence `runs/frozen_test_launcher_qa_61428f1d60334ad586261c45dcbdc7bc/verification_summary.json`. Không sửa core và không mở mẫu/model/analyzer thật trên host; không chạy lại full suite cho TXT/docs.

Chờ console Stage 2 trong VM trước khi đánh giá kết quả RF. Không so F1 test candidate với CV baseline như phép so sánh cùng holdout; không dùng RF metrics để chấm nghĩa câu trả lời Agent.
