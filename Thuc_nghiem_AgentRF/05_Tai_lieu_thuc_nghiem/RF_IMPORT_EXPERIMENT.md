# Phép thử RF với import presence giới hạn trên dev

Trạng thái ngày 22/11/2026: đã nhận log chạy thực tế trong guest cho phép thử import và log **audit metadata thành công lúc 23:20:05**. Run hoàn thành theo chế độ report-only, tái hiện baseline và đạt gate thăm dò trên 45 DEV; audit xác nhận tính nhất quán của 45 OOF và 15 vocabulary đã lưu. Chưa triển khai/fit candidate riêng, chưa xuất bản model cuối cùng hoặc áp dụng schema mới vào core. Chưa có kết quả trên 95 test hoặc dữ liệu ngoài lab. Các kiểm PE fixture ở host vẫn chỉ là bằng chứng chức năng.

Phép thử được đề xuất sau [kết quả âm của 8 cấu hình RF](RF_DEV_EXPERIMENT.md): nested F1 giảm từ 0.7586206896551724 xuống 0.7333333333333333, và lựa chọn trên toàn dev vẫn là baseline. Chỉ khảo sát một họ biểu diễn mới; không tiếp tục mở rộng RF grid hoặc chọn threshold theo lỗi đã thấy.

## Kết quả thực tế trong guest

Nguồn: log console trong `Pasted text.txt`, attachment `LAB_LOG`. Run lưu tại `C:\Lab\AgentRF\runs\rf-dev-imports-a7c66e915d174cc38d8e667b5879dd85`.

Log ghi `baseline_reproduced=true`, `domain=course_lab`, `dev_rows=45` và `status=report_only_no_model_published`.

| Chỉ số trên 45 DEV OOF | Baseline 21 feature | Quy trình nested chọn biểu diễn |
|---|---:|---:|
| TP / FP / TN / FN | 11 / 3 / 27 / 4 | 15 / 0 / 30 / 0 |
| Precision | 0.7857142857142857 | 1.0 |
| Recall | 0.7333333333333333 | 1.0 |
| F1 | 0.7586206896551724 | 1.0 |
| FPR | 0.1 | 0.0 |
| Accuracy | 0.8444444444444444 | 1.0 |

F1 tăng 0.24137931034482762, tương đương khoảng 24.14 điểm phần trăm. Cả 3 outer fold chọn `baseline21_import_presence`; full-dev selection CV cũng chọn biểu diễn này và ghi Precision/Recall/F1/Accuracy bằng 1.0, FPR bằng 0.0. `promising_gate.passed=true`.

Đây là kết quả thăm dò trên **45 DEV cùng nguồn, sau adaptive DEV reuse**. Full-dev selection CV vẫn optimistic. Không diễn giải các số 1.0 thành hiệu quả ngoài lab, hiệu quả trên test hay bằng chứng model sẵn sàng sử dụng. Log xác nhận chỉ ghi báo cáo, giữ baseline và không mở 95 source/vector test.

[Audit báo cáo đã lưu](RF_IMPORT_AUDIT.md) hoàn thành trong guest tại `C:\Lab\AgentRF\runs\rf-import-audit-2d3f67c4727940d785f036b8e795d28f`, theo attachment `LAB_LOG`. Trạng thái là `saved_report_audit_passed_no_model_published`: 15 vocabulary được kiểm từ token metadata của đúng training ID, fingerprint split giữ nguyên và cả 7 lỗi baseline được sửa trong nested OOF. Union outer vocabulary có 35 token. Audit chỉ đọc báo cáo, không đọc/stat/resolve source EXE, tái tạo token, fit RF hoặc mở 95 test.

`GetComputerNameA` và `GetModuleFileNameA` mỗi token có trong 15 mẫu dương, 0 mẫu âm và được giữ ở cả 3 outer fold. `RegSetValueExA` có trong 10 dương/0 âm; sáu API Wininet có trong 15 dương/13 âm mỗi token; `qsort` có trong 0 dương/16 âm và được gắn cờ CRT/runtime/build-proxy. Đây là sự phân tách trong DEV cùng nguồn, chưa là causal feature importance hoặc bằng chứng hết thiên lệch template/build. Hai FN được sửa chỉ đạt score 0.545, gần threshold 0.5; score chưa phải độ tin cậy được hiệu chuẩn.

Bước tiếp theo là [candidate có vocabulary/schema cố định riêng](RF_IMPORT_CANDIDATE.md), giữ baseline để đối chứng. Code và lần fit candidate trong guest chưa được thực hiện tại mốc audit; core Agent vẫn dùng 21 feature `features_v1_course`, live Agent/Ollama chưa được kiểm. Full-dev metrics vẫn là selection CV optimistic; không suy rộng 100% sang ngoài lab hoặc 95 test.

## Hai biểu diễn và RF cố định

1. `baseline21`: giữ nguyên toàn bộ 21 feature gốc, kể cả các cột hằng.
2. `baseline21_import_presence`: cùng 21 feature đó, nối thêm tối đa 64 cột binary presence của DLL/API import.

Cả hai dùng Random Forest 200 cây, seed 198, `n_jobs=2`, threshold 0.5 và các mặc định RF còn lại, gồm `max_features="sqrt"`. Việc tăng số cột cũng làm thay đổi số feature được cân nhắc ở mỗi split theo quy tắc sqrt; kết quả so sánh hai pipeline, không chứng minh quan hệ nhân quả của một API cụ thể.

Không triển khai thêm W+X, entry-point hoặc process-ratio trong vòng này. Chưa có bằng chứng cho phép kết luận W+X/entry-point là hằng trên dữ liệu thật.

## Xác minh nguồn và trích import

Script độc lập [experiment_rf_imports.py](../../scripts/experiment_rf_imports.py) dùng API:

```python
run_import_experiment(feature_csv, split_csv, baseline_run, data_root, new_output) -> dict
```

CLI nhận đúng 5 đối số tương ứng. Script dùng các API core và `pefile` đã có trong venv; không phụ thuộc script thử 8 cấu hình mới được cài.

- Kiểm đường dẫn và hash của 2 input đã ghi trong `input_audit.json`, fingerprint split, 4 JSON baseline, schema/settings, đúng 45 approved dev với 15 positive/30 negative và thứ tự split dùng để học core. Domain tổng hợp metadata/CV/report là `course_lab`; domain feature từng row phải khớp split row `synthetic_lab` hoặc `benign_lab` tương ứng.
- Chỉ giải quyết và đọc đường dẫn của 45 approved dev bên trong `data_root`. Đọc buffer có giới hạn `MAX_FILE_BYTES` và kiểm SHA-256 đã đăng ký **trước khi đưa vào pefile**. Không mở 95 mẫu test hoặc vector test; chỉ được kiểm metadata split của chúng.
- Gọi `extract_features(expected_sha256=...)`, yêu cầu status `ok`, đối chiếu lại đủ 21 số đo với CSV baseline. Parse import từ buffer đã xác minh hash; số DLL và tổng entry import phải khớp `so_dll`/`so_import`. Từ chối parse thiếu, header lỗi, cảnh báo cấu trúc import và định danh không giải mã ASCII được; không biến lỗi thành bộ token rỗng.
- Token DLL là `dll:<tên_DLL_viết_thường>`; token API là `api:<DLL_viết_thường>!<tên_API_chính_xác>`, giữ khác biệt chữ hoa/thường và hậu tố A/W. Ordinal vẫn được đếm trong tổng import nhưng không tạo token API; DLL vẫn có token riêng. Mỗi mẫu dùng một tập token, không dùng số lần lặp.
- Extractor chỉ đọc định danh import thông thường. Không đưa sample ID, tên mẫu, nhãn đánh giá, source/domain, debug string, capa rule hay nhận xét của người đánh giá vào token. Không chọn riêng token chỉ vì nó có trong một FN/FP đã xem. Dynamic resolution và delayed imports nằm ngoài biểu diễn này.

## Vocabulary chỉ học từ training fold

Với từng tập training riêng, tính document frequency là số mẫu training có token, rồi:

1. Giữ token có DF ít nhất 2 (`min_df=2`).
2. Loại token xuất hiện trong mọi mẫu của chính training fold đó.
3. Sắp theo DF giảm dần, rồi token theo thứ tự lexical để xử lý tie.
4. Giữ tối đa 64 token; transform validation bằng đúng vocabulary đã fit, không bổ sung token mới.

Nhãn không được đưa vào encoder. Không dựng vocabulary hoặc tính ngưỡng lọc từ toàn bộ 45 mẫu trước CV. Các cột hằng bị loại ở bước này chỉ là cột token mới, không phải 21 feature baseline.

Coverage được tính trên tổng số cặp mẫu-token, mỗi token chỉ đếm một lần trong mỗi mẫu. “Known” nghĩa là nằm trong vocabulary giữ lại; OOV có thể gồm token bị lọc vì hiếm/hằng/cap hoặc chưa từng thấy trong training. Báo thêm số occurrence validation thật sự chưa xuất hiện trong training để phân biệt hai trường hợp. Mẫu không có token hợp lệ khác với lỗi parse; mẫu số coverage bằng 0 được ghi `null`.

## Nested DEV và full-dev selection CV

Trước khi chọn biểu diễn, tái hiện 45 score/prediction OOF baseline bằng đúng 3 fold ID đã lưu, thứ tự học theo split, sai số tuyệt đối score tối đa `1e-12`.

Mỗi outer train 30 mẫu được chia thành 3 inner fold stratified, shuffle với seed 198: mỗi lần vocabulary chỉ fit trên 20 inner-training mẫu, rồi transform 10 inner-validation mẫu. Chọn giữa đúng hai biểu diễn bằng F1 dương pooled inner OOF, tie theo Recall cao hơn, FPR thấp hơn, rồi ưu tiên `baseline21`.

Sau lựa chọn, dựng lại vocabulary bằng outer train 30, fit RF đã chọn trên 30 mẫu đó, chấm outer validation 15 một lần. Gộp 45 nested OOF để so với baseline, báo confusion/Precision/Recall/F1/FPR/Accuracy và chênh lệch theo cặp.

Full-dev selection CV dùng lại 3 fold đã lưu để so hai biểu diễn, mỗi vocabulary của bước này chỉ fit trên 30 training mẫu. Báo riêng **selection CV optimistic, không phải nested estimate của một model cuối cùng cụ thể**. Không fit thêm model cuối cùng trên 45 mẫu.

Thiết kế họ feature được quyết định sau khi đã quan sát lỗi dev. Vì vậy, dù vocabulary tuân thủ ranh giới fold, kết quả vẫn là thăm dò với **adaptive DEV reuse**; nested CV không xóa được lựa chọn thiết kế dựa trên dữ liệu đã xem. Dữ liệu nhỏ, cùng nguồn không chứng minh khả năng tổng quát sang họ mã độc độc lập. Không cam kết đạt 90%.

## Gate, báo cáo và giới hạn xuất bản

Gate thăm dò được khai báo trước: nested F1 cao hơn baseline, TP không thấp hơn baseline và FP không cao hơn baseline. Với baseline hiện tại, điều kiện là F1 > 0.7586206896551724, TP >= 11 và FP <= 3. Đây là điều kiện để tiếp tục xem xét, không phải chấp thuận đưa model vào sử dụng.

Thư mục mới phải nằm ngoài `data_root` và baseline. Trước khi công bố báo cáo, script kiểm lại hash của toàn bộ input và 45 source đã đọc. Đầu ra gồm:

- `import_experiment_summary.json`: source audit, vocabularies/DF, ID train/validation, coverage của 9 inner fit, 3 outer fit và 3 full-selection fit, metric/delta, gate và cảnh báo.
- `candidate_representation_scores.csv`: 8 row gồm 6 inner-selection score và 2 full-dev selection score.
- `selected_outer_representations.csv`: 3 lựa chọn outer.
- `paired_oof.csv`: 45 dự đoán baseline/nested ghép theo sample ID.

Chỉ ghi báo cáo; không ghi joblib, không thay baseline, không freeze/test và không xuất bản model. Log guest đã xác nhận run import ở trên, [audit metadata thành công](RF_IMPORT_AUDIT.md) và [lần đối chiếu DIE/capa/FLOSS sau cập nhật](VM_CV_PAIR.md). Bước candidate với schema riêng còn ở phía trước; core 21 feature vẫn được giữ. Mốc kiểm chức năng toàn dự án được ghi tại [kết quả kiểm tra](KET_QUA_KIEM_TRA.md).
