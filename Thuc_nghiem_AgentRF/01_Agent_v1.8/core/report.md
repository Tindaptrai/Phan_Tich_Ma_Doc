# Static EXE analysis

- Sample ID: s-70795996bbe74aa4af63a464a836ebaa
- Status: completed
- Domain: course_lab
- Backend: desktop_grounded_ollama_v1
- Backend model: qwen2.5:3b-instruct
- Feature schema: features_v1_course
- Started: 2026-12-02T07:30:17.273364+00:00
- Duration: 79.984 s

## Random Forest

- Model ID: rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2
- RF model schema: features_v2_import_presence_v1
- RF feature count: 56
- Score: 0.115000
- Binary prediction: 0
- The RF score is a model output, not a probability, likelihood, or confidence; a high score does not confirm a label.
- RF model status: candidate_not_frozen

## Observations

- o1 inspect_pe: ok
  Evidence: o1, o1:kich_thuoc, o1:so_section, o1:entropy_max, o1:entropy_tb, o1:so_dll, o1:so_import, o1:so_export, o1:co_overlay, o1:kich_thuoc_overlay, o1:co_tai_nguyen, o1:so_chuoi, o1:so_url, o1:so_duong_dan_reg, o1:section_la, o1:api_reg, o1:api_net, o1:api_proc, o1:api_file, o1:api_dyn, o1:api_crypt, o1:api_anti
- o2 predict_rf: ok
  Evidence: o2
- o3 inspect_packing: ok
  Evidence: o3:packing
  packer_hits: 0, protector_hits: 1
- o4 inspect_capabilities: ok
  Evidence: o4

## Review policy

- External tool required before finish: True
- Agent-selected external attempts: inspect_packing, inspect_capabilities
- Policy satisfied: True

## Model interpretations

Free-text claims below are model interpretations. Their meaning is not independently verified; the dispatcher checks structure and evidence IDs only.

- RF trả về Class 0, rf_score=0.115. Đây là đầu ra mô hình; nhãn mã độc thực tế chưa được xác lập. (o2)
- DIE báo packer=0, protector=1, unknown=0; độ đầy đủ chưa xác lập. Số đếm 0 không chứng minh không có đóng gói/bảo vệ. (o3:packing)
- capa chạy thành công; đầu ra được lưu cục bộ. Chưa có tóm tắt ngữ nghĩa có cấu trúc để kết luận về chuỗi/hành vi. (o4)
- Bộ phân tích PE đo so_section=3. Phép đo riêng lẻ không xác lập có/không có kỹ thuật che giấu. (o1:so_section)
- Bộ phân tích PE đo so_import=1. Phép đo riêng lẻ không xác lập có/không có kỹ thuật che giấu. (o1:so_import)

## Limitations

- Static analysis only. No sample was executed.
- An RF score is a model score. Its value does not give a calibrated probability of malware; a high score does not confirm a label.
- Tool failures and unavailable tools cannot establish absence.
- The dispatcher checks structure and cited evidence IDs. The meaning of model interpretations is not independently verified.
- Local external tool output is retained in JSON. Model context contains only statuses and structured summaries.
- The RF import candidate is not frozen. This run does not measure held-out performance.
