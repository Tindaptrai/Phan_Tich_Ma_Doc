# Phép thử cải tiến RF giới hạn trên dev

Được chuẩn bị theo yêu cầu người dùng ngày 22/11/2026 sau baseline CV F1=75.86%, 4 FN/3 FP. Chỉ nghiên cứu Random Forest, không thay họ model hoặc dùng 95 test để chọn cấu hình.

## Phạm vi cố định trước khi chạy

Giữ 21 feature và threshold 0.5, 200 cây, seed 198, `n_jobs=2`. Tám cấu hình: baseline; leaf2; leaf3; depth4; depth4+leaf2; balanced; balanced+leaf2; balanced+depth4+leaf2. Các cột hằng vẫn có trong baseline.

`scripts/experiment_rf_dev.py` chỉ đọc feature CSV 45 dev, split metadata và 4 JSON của baseline. Nó kiểm input hashes/roles/schema/domain, tái hiện đúng 45 score OOF cũ với tolerance `1e-12` trước khi thử cấu hình. Domain model là `course_lab`; domain từng quan sát phải khớp split row `synthetic_lab` hoặc `benign_lab`, không ép chúng bằng domain tổng hợp.

## Đánh giá

1. Giữ đúng 3 outer fold đã có trong baseline. Mỗi outer train 30 được chia 3 inner fold, thử 8 cấu hình chỉ trên 30 row đó.
2. Chọn bằng F1 dương pooled OOF; tie: Recall cao hơn, FPR thấp hơn, thứ tự cấu hình cố định.
3. Fit cấu hình được chọn trên outer train 30, chấm outer validation 15 một lần. Gộp 45 OOF mới để so baseline.
4. Chọn cấu hình gợi ý trên toàn 45 dev bằng 8 cấu hình/saved 3 fold. Báo riêng là selection CV optimistic; không gán metric nested cho một model cuối cùng cụ thể.

Nested dev đánh giá quy trình chọn cấu hình trong lab có cùng nguồn, chưa là kiểm định độc lập trên họ mã độc mới. Không tìm thêm config tùy ý chỉ để đẩy CV.

## Kết quả thực tế trong guest

Run ngày 22/11/2026: `C:\Lab\AgentRF\runs\rf-dev-tuning-0ffb49223c0e47fb8f4b2fbad1826e7a`. Run xác nhận tái hiện được baseline OOF trước khi thử cấu hình.

| Chỉ số trên 45 dev OOF | Baseline | Quy trình chọn cấu hình nested |
|---|---:|---:|
| TP | 11 | 11 |
| FP | 3 | 4 |
| TN | 27 | 26 |
| FN | 4 | 4 |
| Precision | 0.7857142857 | 0.7333333333 |
| Recall | 0.7333333333 | 0.7333333333 |
| F1 | 0.7586206896551724 | 0.7333333333333333 |
| FPR | 0.1000000000 | 0.1333333333 |
| Accuracy | 0.8444444444 | 0.8222222222 |

F1 giảm khoảng 2.53 điểm phần trăm; Recall không tăng, FP tăng thêm 1. Selection CV trên toàn dev vẫn chọn **baseline**. Đây là kết quả âm của phép thử 8 cấu hình, không phải bằng chứng RF mới tốt hơn. Giữ nguyên baseline, không xuất bản model mới và dừng mở rộng parameter search trong vòng này.

Hướng khảo sát tiếp theo là [một phép thử biểu diễn import presence giới hạn](RF_IMPORT_EXPERIMENT.md). Hướng này được đề xuất sau khi đọc lỗi dev nên kết quả tiếp theo vẫn phải ghi rõ tính thăm dò và việc tái sử dụng dev.

## Đầu ra

Thư mục mới ngoài baseline có `experiment_summary.json`, `candidate_inner_scores.csv` 32 row, `selected_outer_configs.csv` 3 row và `paired_oof.csv` 45 row. JSON giữ ID train/validation của outer/inner để kiểm tra đường biên. Không fit model cuối cùng, không ghi joblib, không đổi artifact RF cũ, không freeze/test. Kết quả thực tế nêu trên không cung cấp lý do thay baseline.

## Kiểm chức năng

Ở mốc kiểm riêng phép thử này, root chạy **182 test qua trong 76.45 giây**, gồm 7 test experiment. Reviewer phát hiện guard domain tổng hợp không phù hợp với hai domain quan sát của guest; đã tái hiện RED, sửa và thêm success case mixed-domain thực tế. Scoped rereview approved. PowerShell wrapper cũng chạy trọn trên synthetic fixture và tái hiện baseline thành công; không đưa metric fixture làm kết quả malware. Mốc kiểm toàn dự án mới nhất được ghi tại [kết quả kiểm tra](KET_QUA_KIEM_TRA.md).

Khối đối chiếu hai mẫu và khối tuning được đóng gói tự chứa để chạy bằngvenv hiện có trongguest. Tuning đã có kết quả thực tế âm ở trên. Log guest kế tiếp xác nhận bản sửa DIE/FLOSS hoạt động và [phép thử import](RF_IMPORT_EXPERIMENT.md) đạt nestedDEV F1=100% trên45mẫu. Đó là một pipeline biểu diễn mới, vẫnRF; không biến kết quả âm của phép thử8cấu hình thành kết quả tốt hơn. Rà OOF/từ điển từ báo cáo đã lưu còn chờ; chưafit model import cuối cùng hoặc mở95test.
