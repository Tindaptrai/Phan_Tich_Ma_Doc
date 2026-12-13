# Rà báo cáo import trước khi fit candidate

## Căn cứ và phạm vi

Log guest lúc **23:20:05 ngày 22/11/2026** xác nhận audit báo cáo của run `rf-dev-imports-a7c66e915d174cc38d8e667b5879dd85` đã thành công. Nguồn là `Pasted text.txt`, attachment `LAB_LOG`. Audit mới lưu tại `C:\Lab\AgentRF\runs\rf-import-audit-2d3f67c4727940d785f036b8e795d28f`, trạng thái `saved_report_audit_passed_no_model_published`, domain `course_lab`.

Mục đích bước này là kiểm tính nhất quán của metadata đã lưu và ghi lại các import có thể phản ánh nguồn build. Audit không tái tạo token từ byte EXE, không thử feature mới, không chọn lại threshold/token theo nhãn, không gọi analyzer hoặc fit RF. Cả 95 source/vector test vẫn chưa được mở; không có model được xuất bản hoặc thay thế.

## Đầu vào được phép đọc

Hàm `audit_saved_report(import_run, split_csv, baseline_cv_json, new_output)` đọc `import_experiment_summary.json` và `paired_oof.csv` trong đúngrun được chọn, CSVsplit đã duyệt và JSONdevCV gốc được truyền tường minh. Không theo đườngdẫn được ghi trong `source_hashes` hoặc `source_audit` để đọc/stat/resolve sample; chỉ so sánh biểu diễn đườngdẫn vàhash đã lưu.

## Các kiểm tra

1. Đúng45IDdev approved, nhãn/SHA/role vàfingerprint khớpsplit;95holdout chỉ có metadata. Đủ45OOF duy nhất, nhãn/fold/hash vàbaseline score khớp báo cáoCV gốc, quyết định đúngthreshold0.5.
2. Tính lại confusionmatrix vàPrecision/Recall/F1/FPR/Accuracy của baseline/nested từOOF; so vớiJSON. Kiểm trạng tháireport-only, baseline reproduced, gate và lựa chọn3fold.
3. Rà15vocabulary:9inner,3outer,3full-dev selection. IDtrain/validation không giao nhau, đúngphạmvi củaouter; tính lạiDF từ token của đúngtrainID, loại tokenhằng/singleton, sắpDF giảm/lexical vàcap64. Không lấy token/DF từvalidation để bổ sungvocab.
4. Lập bảng uniontoken ở3outervocab: sốmẫu dương/âm có token, sốfold giữtoken vàcờ CRT/math/runtime để người kiểm xem thiên lệch. Top20 được sắp để xem xét, không được dùng để tự loại/thêm feature hoặc đổi nhãn.
5. Lưu báo cáo mới vàCSVaudit. Không ghi vào dataset, baseline hoặc runexperiment cũ.

Các dấu hiệu import có thể nhận diện các bản dựng chung mãgốc, startup/runtime, CRT hoặc tùy chọn liên kết. APIcó mặt trong một lớp chưa chứng minh là hành vi mãđộc hay nguyênnhân dựđoán. Bước này kiểm báo cáo; không tái kiểm byteEXE hoặc tự chứng minh khả năng tổngquát.

## Kết quả audit thật trong guest

Log xác nhận đủ **45 DEV, 95 holdout metadata, 15 vocabulary đã kiểm** (9 inner, 3 outer, 3 full-dev selection). Fingerprint split giữ nguyên:

```text
9aa8fc83c55e1ecf0e901675fb18401a535b2c41280c56d54b0998ceca0ea347
```

Baseline được tái hiện: TP=11, FP=3, TN=27, FN=4, F1=0.7586206896551724. Nested OOF giữ TP=15, FP=0, TN=30, FN=0; Precision/Recall/F1/Accuracy=1.0 và FPR=0.0. Gate thăm dò đạt. Cả 3 outer fold và full-dev selection CV chọn `baseline21_import_presence`. Full-dev metrics vẫn là **selection CV optimistic**, không phải ước lượng độc lập của một model cuối cùng đã fit.

Cả **7 lỗi baseline (4 FN, 3 FP)** đều đổi thành dự đoán đúng trong nested OOF. Hai FN có SHA-256 bắt đầu bằng `14888e3f625b` và `2b18c3d08b00` đạt nested score **0.545**, chỉ cao hơn threshold 0.5 là 0.045. Score này là đầu ra của model, chưa được hiệu chuẩn thành độ tin cậy hoặc xác suất mã độc.

`token_audit.csv` có **35 token trong union của 3 outer vocabulary**. Các quan sát sau dựa trên sự có mặt trong 15 mẫu dương và 30 mẫu âm; mọi token trong bảng đều được giữ ở cả 3 outer fold:

| Token / nhóm token | Số mẫu dương có token | Số mẫu âm có token | Ghi chú rà soát |
|---|---:|---:|---|
| `api:kernel32.dll!GetComputerNameA` | 15 | 0 | Phân tách lớp trên DEV cùng nguồn |
| `api:kernel32.dll!GetModuleFileNameA` | 15 | 0 | Phân tách lớp trên DEV cùng nguồn |
| `api:advapi32.dll!RegSetValueExA` | 10 | 0 | Sự có mặt của import, chưa xác nhận hành vi thực thi |
| Sáu API Wininet nêu dưới và `dll:wininet.dll` | 15 mỗi token | 13 mỗi token | Có cả trong mẫu âm; không tự phân biệt mã độc |
| `api:api-ms-win-crt-utility-l1-1-0.dll!qsort` | 0 | 16 | Cờ CRT, runtime và build-proxy đều bật |

Sáu API Wininet là `HttpOpenRequestA`, `HttpSendRequestA`, `InternetCloseHandle`, `InternetConnectA`, `InternetOpenA` và `InternetReadFile`, đều thuộc `wininet.dll`.

Đây là kiểm metadata nhất quán, không phải causal RF importance hoặc bằng chứng đã loại bỏ thiên lệch nguồn. Các API phân tách lớp vẫn có thể phản ánh template g1/benign chung, startup/runtime, CRT hoặc cách build. Cờ không bật ở một token cũng không chứng minh token đó không mang dấu hiệu nguồn. Không dùng bảng này để tự loại/thêm feature, đổi nhãn hoặc diễn giải kết quả 100% thành hiệu quả ngoài lab/test.

## Bước tiếp theo sau audit

Theo [kế hoạch candidate với vocabulary/schema riêng](RF_IMPORT_CANDIDATE.md), bước tiếp theo là fit một candidate có phạm vi giới hạn trên45approvedDEV, giữbaseline vàlưuartifact mới. Vocabularycuối cóthể khác35tokenunionouter. **Code/góicandidate đãchuẩnbị vàkiểm bằngfixture; fitcandidate thật trongguest đangchờ.** CoreAgent hiện vẫn dùng21feature `features_v1_course`; livebackend/Ollama, rà nhãnđộclập vàfreeze phảihoànthành trước95test.

## Cách chạy trong FLARE VM

Script nguồn: [audit_rf_import_report.py](../../scripts/audit_rf_import_report.py), CLI nhận4đối số theoAPI trên. Khối PowerShell tự chứa tại `PROJECT_ROOT\outputs\KIEM_TRA_BAO_CAO_IMPORT.ps1`; chép file nguyên bản vào `C:\Lab\AgentRF` trongguest. Mở `PROJECT_ROOT\outputs\CHAY_KIEM_TRA_BAO_CAO_IMPORT.txt` trênhost, sao chép nguyên khối vào PowerShell củaVM. Launcher kiểmSHA-256 trước khi chạy:

```text
f38d210f5207e2b84430a98d5f317f21872be089e68d9c086ed61df96ba820ff  KIEM_TRA_BAO_CAO_IMPORT.ps1
```

Khối lệnh dùngvenv hiện có, đọc đúngrunimport a7c66.../split/dev_cv gốc và ghi vào `C:\Lab\AgentRF\runs\rf-import-audit-<guid>` mới. Chỉ tạo `audit_summary.json` và `token_audit.csv`. Console có `IMPORT AUDIT READY`; cần đọc `status`, `vocabularies_verified`, số lỗi baseline đã sửa và `top_separating_tokens`.

## Bằng chứng kiểm chức năng

Root chạy15test của helper: **15passed trong1.88giây**, gồm từchối từđiển/DF sai, IDtrain rò validation, sai nhãn/fold/hash/decision, pathngoàiroot và pathkhác nhưng cùngroot, giữoutput cũ. Reviewer xác nhận đã vá kiểmpath bằng `PurePath` khớp đúng `data_root / relative_path`, khôngstat/resolve/open sample.

Pythonpayload củaPS1 chạy được trên2case host: JSON/CSVfixture thuầnmetadata và báo cáo do chính script experiment trước đó tạo từ PEfixture vôhại. Cả2xác minh45dev/95holdout/15vocabulary; không đọc source hoặc fitRF, chỉghi2fileaudit. WindowsPowerShell5.1 parsePS1/launcher khônglỗi. Đây là các mốc kiểm chức năng trước lần audit guest thành công lúc23:20:05, được giữ riêng với bằng chứng dữ liệu thật ở trên. Mốc fullsuite213test trước vẫn được lưu riêng.
