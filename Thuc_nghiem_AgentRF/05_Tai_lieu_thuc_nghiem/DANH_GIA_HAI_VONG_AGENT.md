# Đánh giá thủ công hai vòng Agent trên DEV

Đối chiếu hoàn tất theo đồng hồ guest **23/11/2026 lúc 10:17:57**. Đây là đánh giá hai trường hợp DEV đã chọn trước và đã dùng huấn luyện RF; không phải phép đo accuracy, generalization hoặc độ ổn định của Agent. Không thay báo cáo máy gốc.

## Bằng chứng được quan sát

| Trường hợp | Positive DEV | Benign DEV |
|---|---|---|
| Tệp đã chọn trước | bienthe_g1_12.exe | lanhtinh_05.exe |
| Nhãn trong manifest | 1, synthetic lab | 0, benign lab |
| RF score / class | 0.9 / 1 | 0.085 / 0 |
| Agent chọn công cụ | inspect_packing | inspect_packing |
| Sau observation | finish, completed | finish, completed |
| Elapsed tại finish | 62.032 s | 63.719 s |
| DIE summary | packer=0, protector=0, unknown=1, inconclusive=true | packer=0, protector=0, unknown=1, inconclusive=true |
| Summary trong model context | Khớp saved report | Khớp saved report |
| HTTP | Hai response đầy đủ | Hai response đầy đủ |

Cùng RF candidate 56 feature, model ID `rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2`, Qwen2.5 3B trên Ollama CPU/schema; không đổi ngưỡng 0.5, vocabulary, prompt hoặc policy giữa hai lượt. Controller yêu cầu tối thiểu một external attempt; model tự chọn DIE, không bị buộc chọn tên tool cụ thể. Chưa chứng minh nội dung observation làm thay đổi kết luận.

## Chấm nhận định theo phạm vi bằng chứng

| Nguồn | Nhận định SLM | Đánh giá thủ công |
|---|---|---|
| Positive, o2 | Mẫu likely malicious dựa RF score và prediction | Phù hợp hướng class 1, nhưng score chưa là xác suất mã độc; thiếu phân biệt dự đoán mô hình với kết luận về tệp. Sáu o2 chỉ là một nguồn duy nhất. |
| Benign, o2 | Không chứa known malware dựa RF | Vượt bằng chứng. RF chỉ trả class 0/score 0.085; chưa chứng minh vắng mã độc và không thực hiện tra danh sách known malware. |
| Benign, o3:packing | Không obfuscated | Không được hỗ trợ. DIE trả Unknown/inconclusive; quét signature packing cũng không bao quát mọi kỹ thuật làm rối. |
| Benign, o3:packing | Không có known packer/protector signatures | Zero hits hỗ trợ mô tả kết quả của lần quét, nhưng câu thiếu giới hạn phạm vi và bỏ Unknown/inconclusive. Không chấp nhận như kết luận tệp không bị pack/protect. |

Chưa có chuẩn chấm claim định trước cho quần thể mẫu, không biến bảng này thành tỷ lệ đúng/sai tổng quát. Nhãn dự đoán phù hợp manifest trên hai training case không khắc phục các suy diễn quá mức của SLM.

## Cách viết có đủ căn cứ

> RF dự đoán lớp 0 với score 0.085 ở ngưỡng 0.5. Kết quả này là dự đoán của mô hình trong miền course_lab, chưa chứng minh tệp an toàn. DIE không ghi nhận hit packer/protector trong lần quét này, có một kết quả Unknown và đánh dấu chưa kết luận được; chưa đủ bằng chứng xác định tệp có bị đóng gói hoặc làm rối hay không.

Đây là diễn đạt do người đánh giá viết từ số đo đã lưu, không phải câu trả lời mới của Qwen hoặc kết quả đã được framework tự sửa.

## Trạng thái và mốc tiếp theo

Đã kiểm chức năng model chọn tool, controller gọi tool, trả observation và model finish trên hai DEV case. Chưa đạt mục tiêu nhận định tự do luôn bám bằng chứng. Citation existence/JSON Schema chỉ kiểm cấu trúc và ID, không xác minh nghĩa; `completed` không đồng nghĩa báo cáo phân tích được chấm đúng. `claims_semantic_validation=not_performed` vẫn là trạng thái thực.

Trước phần chấm cuối, cần hoàn thiện cách báo cáo số đo có thể kiểm chứng và đánh dấu nhận định SLM cần người duyệt. Không tự sửa/xóa claim gốc hoặc coi heuristic từ khóa là bộ kiểm nghĩa đầy đủ. Không tiếp tục replay cùng hai case để tìm một câu trả lời đẹp hơn. Trước khi mở test, chốt hợp đồng freeze/evaluate cho schema candidate và hoàn tất hoặc công khai trạng thái peer label review; không dùng generic baseline freeze/evaluate cho candidate chưa được hỗ trợ.

RF vẫn `candidate_not_frozen`, 95 test source/feature chưa mở theo runner logs. Không thêm dữ liệu, đổi nhãn, fit RF, hiệu chỉnh score, mở test hoặc thay prompt trong bước đánh giá này.

## Truy nguyên

- Positive run: `C:\Lab\AgentRF\runs\agent-schema-dev-133b6b01327e4b988533919d84530aaa`; live attachment `LAB_LOG`, saved-evidence output do người dùng gửi 10:05:30.
- Benign run: `C:\Lab\AgentRF\runs\agent-schema-benign-dev-6073a8792f37483788ec1385c897d003`; live attachment `LAB_LOG`, saved-evidence attachment `LAB_LOG` lúc 10:17:57.
- Saved-evidence blocks chỉ đọc `agent/report.json` và `http/02/request.json`; không gọi model/tool và không đọc tệp mẫu/RF.
