# Mô hình ứng viên RF với từ điển import cố định

## Thiết kế và phạm vi được tiếp tục từ kế hoạch

Đồ án đã chọn so sánh baseline21 với21+import presence, kiểm báo cáo trước khi fitcandidate. Log guest lúc23:20:05 ngày22/11/2026 xác nhận audit15vocabulary/45OOF thành công, fingerprint giữ nguyên,7lỗi được sửa và35token trong unionoutervocab. Hai tokenGetComputerNameA/GetModuleFileNameA có ở15/15dương và0/30âm; đó là dấu hiệu phân tách lab, không tự xác định mãđộc.

Lựa chọn triển khai: fit một **candidate riêng**, giữbaseline để đối chứng. DùngRF200cây/seed198/n_jobs2/max_features=sqrt, threshold0.5; vocabulary fit một lần trên toàn45approveddev theo min_df2/dropconstants/cap64. Từđiển cuối có thể khác35tokenunion của3outerfold. Chỉ ghi artifact mới cùng schema/từđiển vàprovenance; việc mở rộng consumerAgent/freeze/test là bước tiếp sau.

Log người dùng lúc **23:37:44 ngày 22/11/2026** đã xác nhận fit candidate thật trong guest thành công. Artifact có schema riêng và chưa được đưa vào Agent. Consumer tương thích đang được triển khai theo [kế hoạch tích hợp](AGENT_IMPORT_INTEGRATION.md), chưa hoàn tất; đường baseline 21 feature `features_v1_course` vẫn được giữ.

## Kết quả fit candidate thật trong guest

| Mục | Giá trị từ log guest |
|---|---|
| Run | `C:\Lab\AgentRF\runs\rf-import-candidate-6e179a4e5aa941f9a07ddbc6de523881` |
| Model ID | `rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2` |
| Trạng thái | `candidate_not_frozen` |
| Training | 45 approved DEV |
| Feature | 21 feature gốc + 35 token import = **56 cột** |
| Schema | `features_v2_import_presence_v1` |
| Round-trip | 45 decision giống nhau sau lưu/nạp; tolerance score tuyệt đối `1e-12` |

SHA-256 do log guest ghi nhận:

```text
e99b58b5ef1dd765417927191d26ddf84884cd1387f4be1d75914cf4d47e1756  rf_import_candidate.joblib
f8821204e9f97060dd96c24df8de437d33d4d146847583887ee23459cea4dee6  rf_import_candidate.json
```

Từ điển 35 token được fit trên toàn 45 DEV và khóa trong artifact/schema của candidate. Baseline được giữ nguyên; 95 source/vector test chưa được mở. Candidate chưa freeze và chưa tích hợp vào core Agent hoặc chạy với backend live.

Round-trip xác nhận tính nhất quán khi lưu/nạp và dự đoán lại, **không phải accuracy, CV hoặc một phép đánh giá tổng quát hóa mới**. Nested DEV 100% và full-dev selection CV thuộc phép thử import trước đó; vẫn chịu adaptive DEV reuse và cùng nguồn lab. Chưa có metric của candidate trên 95 holdout hoặc ngoài lab.

## Quy trình triển khai đã dùng

1. Tạo `scripts/fit_rf_import_candidate.py` vàtest tương ứng. API `fit_candidate(features_csv, split_csv, baseline_run, data_root, import_run, audit_run, new_output)`; CLI7đối số. Dùng lại helper experiment/audit trong cùng thư mục script thay vì nhân bản thuật toán tríchimport/từđiển.
2. Xác nhận audit đã qua/gateđạt/full-dev chọnimport; chạy lại metadataaudit vào staging. Xác minh baseline/inputhash, đúng45approveddev; hashbuffer trướcparse, đo lại21feature, đối chiếu token với báo cáo import.95test chỉmetadata.
3. Fit vocabulary trên45dev rồiRF một lần. Ghi `rf_import_candidate.joblib`, sidecarJSON chứa `features_v2_import_presence_v1`, thứtự21featuregốc+token hiệndiện, vocabDF, tham số/thưviện, trainID/hash/origin/fingerprint, cảnhbáo cùngnguồn và thamchiếu experiment/audit. Không báo trainingaccuracy làm hiệu quả mới.
4. Reload artifact vừa tạo từ staging để kiểm kiểu/shape/schema/vocabulary và round-trip predict nhấtquán. Kiểm lại input/sourcehash trước xuất bản ra thư mục mới. Lưu `candidate_summary.json`, audit kèm theo và từđiển để kiểm lại; không freeze hoặcghi đè artifact cũ.
5. Test với PEfixture vôhại/metadata: thànhcôngmixed-domain, từchối thay nguồn/hash/token/nhãn/schema, output cũ được giữ, artifactnhiềucột gắn đúngtừđiển. Chạy focusedtests vàwrapper trênfixture, rà soát độc lập.
6. Đónggói offline3scriptPython+PSlauncher choVM dùngvenvhiện có. Tấtcảfile cóchecksum, mọi output mới. Log fit candidate thật lúc23:37:44 đã ghi ID/hash/sốfeature ở trên; kết quả fixture vẫn được giữ riêng, không dùng làm metricmalware.

Candidate vẫn cần consumer tương thích vàkiểmAgent/nguồn nhãn trướcfreeze95test. Các thao tác trongbước này chỉ đọcPE tĩnh; không thựcthi mẫu, gọiAPI/SLM hay sửa nhãn/split.

## Đã triển khai và kiểm chức năng

Đã có [fitter](../../scripts/fit_rf_import_candidate.py), [9test chuyên biệt](../../tests/test_fit_rf_import_candidate.py) và [builder](../../scripts/build_vm_candidate_package.py). Worker xác nhận9test qua trong28.88giây. Các test dùng một experimentfixture chung và kiểm schema/order, lớp0/1, sốcột, phiênbảnencoder/pefile/NumPy/sklearn, giữinput/output cũ, từchối source/report thayđổi và token giả dù auditmetadata vẫnqua. Load/predict dùng đườngdẫn nguồn thuầnlexical để không truycập45filetrain; roundtrip so cảmetadata,score vàdecision.

Root đã chạy nguyênbootstrap tronggói trênbáocáo do experiment tạo từ PEfixture vôhại: fit45dev với23cột(21+2tokenfixture), reloadnhấtquán,95đườngdẫnholdout khôngtồn tại vàtoànbộinputgiữnguyên. Đây là kiểm phầnmềm, khônglàmetricmalware hay sốfeature của modelguest thật. Không sửa core nên mốc fullsuite213test trước được giữriêng.

## Gói chạy trong guest

- ZIP: `PROJECT_ROOT\outputs\AgentRF_rf_import_candidate_20261122.zip`,22.354byte.
- SHA-256: `fa75f9403aaf6d04153e639d422d4c4a5cd3fe7a52802ee1df81e8cc19c49f3d`.
- Launcher giao riêng: `PROJECT_ROOT\outputs\CHAY_HUAN_LUYEN_RF_IMPORT_CANDIDATE.txt`.

ChépZIP vào `C:\Lab\AgentRF` trongVM; mởfilelauncher trênhost, sao chép nguyênkhối vàoPowerShell củaVM. Nókiểm ZIP trướcgiảinén vàkiểm cảPS1/3Pythonpayload trướcchạy. Gói cuối khớp từngbyte với payload đã chạyfixture; CRC/đườngdẫn/hash/PythonAST/PowerShell5.1AST đều qua.

Outputmới dưới `C:\Lab\AgentRF\runs\rf-import-candidate-<guid>` gồm `rf_import_candidate.joblib`, `rf_import_candidate.json`, `candidate_summary.json`, `vocabulary_report.json` và `fresh_audit`. Console in `RF IMPORT CANDIDATE READY`. Metadata lưu từđiểncuối cùngschema `features_v2_import_presence_v1`, encoder/parser/thưviện vàprovenance.

**Fitcandidate thật đãcó logthànhcông23:37:44.** [Consumer/dispatcher/report tươngthích](AGENT_IMPORT_INTEGRATION.md) đã cócode,gói vàkiểmhost272test; lầnchạy gói trongVM vàbackendOllamalive cònchờ. Statuscandidate vẫncandidate_not_frozen;95test chưa mở,baselinegiữnguyên.
