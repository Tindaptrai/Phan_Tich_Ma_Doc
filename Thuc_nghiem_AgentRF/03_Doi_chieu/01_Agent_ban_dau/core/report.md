# Static EXE analysis

- Sample ID: s-0909b559188640dfa73c4fb1aa78a9ef
- Status: completed
- Domain: course_lab
- Backend: ollama
- Backend model: qwen2.5:3b-instruct
- Feature schema: features_v1_course
- Started: 2026-11-25T13:28:00.568708+00:00
- Duration: 67.047 s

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

## Review policy

- External tool required before finish: True
- Agent-selected external attempts: inspect_packing
- Policy satisfied: True

## Model interpretations

Free-text claims below are model interpretations. Their meaning is not independently verified; the dispatcher checks structure and evidence IDs only.

- The sample does not contain any known malware based on the Random Forest model. (o2)
- The sample does not exhibit obfuscation or anti-analysis techniques based on the inspect_pe tool analysis. (o1:kich_thuoc, o1:so_section, o1:entropy_max, o1:entropy_tb, o1:so_dll, o1:so_import)

## Limitations

- Static analysis only. No sample was executed.
- An RF score is a model score. Its value does not give a calibrated probability of malware; a high score does not confirm a label.
- Tool failures and unavailable tools cannot establish absence.
- The dispatcher checks structure and cited evidence IDs. The meaning of model interpretations is not independently verified.
- Local external tool output is retained in JSON. Model context contains only statuses and structured summaries.
- The RF import candidate is not frozen. This run does not measure held-out performance.
