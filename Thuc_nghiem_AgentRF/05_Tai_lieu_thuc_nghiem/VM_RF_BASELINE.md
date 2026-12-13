# RF baseline đầu tiên trên dev trong FLARE VM

Nguồn: log người dùng ngày **22/11/2026 lúc21:41:35, Asia/Saigon**. Chưa trực tiếp đọc artifact trong guest.

```text
C:\Lab\AgentRF\runs\rf-baseline-021916cece254766b8931bcdf1601463
  rf.joblib
  rf.json
  dev_cv.json
  input_audit.json
  baseline_summary.json
```

ModelID `rf-2bbae1e83af446788959bd314a2afbdc`, domain `course_lab`,45vector dev/21feature, RF200cây,seed198,n_jobs2. CV phân tầng3fold có45dự đoán ngoài fold (OOF),15dương mô phỏngg1 và30lành lab.

## Kết quả CV nội bộ

| Đáp án | Dự đoán1 | Dự đoán0 |
|---|---:|---:|
| Dương mô phỏng (15) | TP11 | FN4 |
| Lành lab (30) | FP3 | TN27 |

| Chỉ số | Giá trị |
|---|---:|
| Precision | 78.57% |
| Recall dương | 73.33% (11/15) |
| F1 | 75.86% |
| FPR âm | 10.00% (3/30) |
| Accuracy | 84.44% (38/45) |
| Luôn đoán âm trêndev | 66.67% (30/45) |

Accuracy cao hơn baseline luôn âm17.78điểm phần trăm; điều này chưa chứng minh tổng quát hóa ngoài lab. Cảnh báo cùng nguồn được giữ nguyên. Kết quả chưa đo trên95test và không phải tỷ lệ phát hiện mã độc thực tế ngoài lab.

## Feature

8cột hằng trêndev: `so_section`, `so_export`, `co_overlay`, `kich_thuoc_overlay`, `co_tai_nguyen`, `section_la`, `api_dyn`, `api_crypt`. Giữ đủ21cột cho baseline;13cột còn lại có biến thiên.

Top3 impurity importance của model fit45 là `so_chuoi`0.153943, `api_proc`0.130902, `api_anti`0.119868. Importance này mô tả model45, không giải thích trực tiếp quyết định của từng modelOOF fit30 và không phải bằng chứng nguyên nhân/hành vi độc hại. Tên `api_anti` tự nó không chứng minh anti-analysis.

## Việc tiếp theo

Xuất7lỗiOOF (4FN/3FP), chọn FN scorethấp nhất và FP scorecao nhất, tie theo relative_path. Đối chiếu các mẫudev bằng công cụ PE thứ hai và rà phép đo/căn cứ nhận định. Bảng tên file/nhãn chỉ dành cho người đánh giá, ngoàiX và ngoài promptAgent. Sau đó thực hiện ablation/hoàn thiệnAgent, rồi mớifreeze/test.

Khối diagnostic đã thử bằng bản ghiCVfixture có4FN/3FP. Người dùng sauđó gửi đủ7case vàtoolpaths từguest21:53; xem [hai lỗi điểnhình](VM_CV_PAIR.md). Ở mốc21:53 đãchuẩn bịđối chiếu và [phép thử8RFconfig](RF_DEV_EXPERIMENT.md), chưa cólog analyzer/tuning thật. Model baseline vẫn `provisional_baseline_not_frozen`.

Cập nhật 23:37:44 ngày 22/11/2026: [candidate import riêng](RF_IMPORT_CANDIDATE.md) đã fit trên 45 DEV với 56 cột, `candidate_not_frozen`; baseline 21 cột ở đây được giữ nguyên. Round-trip artifact của candidate không thay thế kết quả CV baseline. [Consumer Agent tương thích](AGENT_IMPORT_INTEGRATION.md) đang triển khai, chưa có backend live và 95 test vẫn chưa mở.
