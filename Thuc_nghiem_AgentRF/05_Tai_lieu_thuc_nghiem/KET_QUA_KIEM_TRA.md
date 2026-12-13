# Trạng thái bản đầu và kết quả kiểm tra

**Ứng dụng Windows một EXE đã triển khai:** [AgentRF Desktop](../../docs/DESKTOP_APP.md), RF nhanh/Agent CPU, snapshot20MiB, worker queue/Tk, facts/claims tách riêng và export chỉ report. Engine frozen không đổi. Service20/GUI21kiểm tập trung qua; fullsuite484passed248,49s trước bước cuối thuần scrolllayout vàGUIregression sau đó qua riêng. Native125%DPI/900x620+1040x700 và privatePS5bootstrap/shortcut/RFfixture/export qua; chưa có run ứng dụng thật trong VM.

**Audit E2 đã qua, nhận ngày25/11/2026:** [saved_e2_consistency_passed](evidence/e2_consistency_reported_20261125.json), xác minh95prediction/95observation, overlap ID/hash train-test0; phép tính lại TP15/TN80/FP0/FN0 khớp. Observations SHA fcf0861331645b4df3e5792c6216daad936880acf83fc1a97a62245339ea01a4; audit mở0source/deserialize0/replay0, peerpending140. Phần thực nghiệm RF và hậu kiểm nhất quán đã hoàn tất trong phạm vi E2; hồ sơ nộp và phần Agent còn cần hoàn thiện.

**Mốc E2 guest 25/11/2026 lúc 15:24:13:** [RF candidate đã chấm đủ95/95](KET_QUA_E2_RF.md), lỗi0/coverage100%, TP15/TN80/FP0/FN0; Accuracy/Precision/Recall/F1=100%, FPR0 quan sát trên bộ này. Eval SHA b40340c95c67e26512d157a97352505b19917b83afdf130189d0bb7d659b3b49. Peer review vẫn pending140; test nguồn/nhãn trùng miền, positive cùng nguồn g1/g2, không suy ra hiệu quả ngoài lab hoặc độ đúng SLM. E2 đã dùng; giữ nguyên model và attempt, chỉ hậu kiểm saved report/metadata. Khối audit đã qua PS5/sáu metadata fixture, kết quả audit guest còn chờ.

**Mốc guest mới 25/11/2026 lúc 15:16:57:** [candidate release đã được chuẩn bị](VM_CANDIDATE_RELEASE_READY.md), model ID khớp, module SHA6621..., release SHA166315..., existing modules modified=0, test sources opened=0. Pending independent label review vẫn 140/140 và được công khai. Đã kiểm TXT gọi Stage 2 đúng hồ sơ bằng PS5 AST/năm child mock; chưa có metric E2 thật, không thay core hoặc mở test trên host.

Ngày: 22/11/2026, Asia/Saigon.

Bổ sung log mới theo **đồng hồ guest: 23/11/2026 lúc 00:00:09** cho cập nhật consumer và scripted smoke. Timestamp này được ghi theo VM; các mốc kiểm host ngày 22/11/2026 bên dưới được giữ nguyên.

Cập nhật ngày 23/11/2026: Ollama CPU thật đã chạy trong FLARE VM, RF score 0.9/class 1 giữ nguyên. Sau bản sửa early finish, log guest 08:33:12 cho thấy model chọn YARA chưa cấu hình rồi finish với invalid evidence; workflow needs_review, không có tool thành công. Đã sửa inventory theo file/config thực và thêm audit proposal bị bác; bản mới còn chờ chạy trong guest. Host chỉ kiểm fixture, không chạy Ollama/model/mẫu môn học.

Mốc mới 08:47:35: inventory patch applied, ba tool sẵn dùng đúng, RF bất biến; backend_error bước 1 `Ollama did not return one valid JSON action`, chưa có action/analyzer. Raw response/cause gốc chưa giữ nên chưa biết lỗi cụ thể. Diagnostic replay đã qua 54 kiểm tập trung và AST, không sửa core/validation; chờ log guest để điều tra, không suy đoán parser/model phải đổi.

Diagnostic 09:00:55 đã trả dữ liệu: HTTP 200/JSON API hợp lệ nhưng content rỗng, tool_calls vắng, capture đủ 314 byte, eval_count 92/stop. Không quy kết nguyên nhân nội bộ. Transport schema opt-in giữ model/controller và thêm capture per-step, đã kiểm phần mềm; lần chạy schema thật trong guest còn chờ.

**Kết quả thực mới nhất 09:38:02:** schema live run đã completed. SLM chọn inspect_packing và nhận tool success trước finish; CPU server3180/size_vram0, RF 0.9/class 1 bất biến, 95 test chưa mở. Hai request đầy đủ, không HTTP truncation. Claim còn diễn giải likelihood và lặp o2 sáu lần (một ID duy nhất); cần xem typed DIE summary và chấm nội dung thủ công trước benign DEV/freeze. Đây là mốc chức năng có policy, chưa là accuracy hoặc semantic validation.

**Đối chiếu saved evidence 10:05:30:** o3 DIE status ok nhưng unknown_hits=1, scan_inconclusive=true, packer/protector hits=0. Request thứ hai đã chứa đúng summary này; claim cuối chỉ dẫn o2 lặp sáu lần. Chưa có xác nhận mã độc độc lập từ DIE hoặc bằng chứng model sử dụng observation để đổi kết luận. Đã chuẩn bị một benign DEV cùng cấu hình, kiểm AST/derivation/fixture qua; lượt live trong VM còn chờ.

**Benign live 10:12:13:** cùng cấu hình đã completed, RF 0.085/class 0, SLM chọn DIE thành công rồi finish elapsed 63.719 s; hai HTTP đầy đủ, CPU PID 3180, không mở test. Claim “không mã độc” và “không làm rối” vượt bằng chứng; DIE summary của chính benign run chưa in nên đang đọc saved JSON, không giả định kết quả positive áp dụng cho benign. Các lỗi PowerShell sau 10:12:39 là do dán lại output thành lệnh, xuất hiện sau lượt Agent đã hoàn tất.

**Đối chiếu benign 10:17:57 hoàn tất:** DIE Unknown/inconclusive, summary đã tới model nguyên vẹn. “Không obfuscated” không được hỗ trợ; “không mã độc” vượt kết quả class 0; zero packer/protector hits phải giới hạn theo lần quét và nêu Unknown. Đã ghi [đánh giá thủ công hai lượt](DANH_GIA_HAI_VONG_AGENT.md), không sửa code/prompt hoặc tạo thêm replay. Chức năng gọi tool đã chạy, tính đúng của nhận định tự do chưa đạt; candidate chưa freeze và 95 test chưa mở.

**Luồng candidate release riêng đã kiểm host:** [metadata-only readiness và evaluator RF-only](../../docs/VM_CANDIDATE_RELEASE.md) giữ nguyên joblib/sidecar candidate, khóa provenance/feature order/vocabulary/config/code/runtime và công khai pending peer review. 29 kiểm tập trung qua; root full suite **444 passed trong 222,35 s**. Actual PS5 Stage 1/CLI trên fixture qua khi không tồn tại test source; 95 thiếu được ghi 95 lỗi/coverage0/accuracy N/A, không opt-in và chấm lại bị từ chối. Rà độc lập spec/quality PASS. Launcher chỉ chuẩn bị release, không gọi test; chờ readiness thật trong guest, chưa có metric 95 E2.

## Đã thực hiện

- Mã nguồn ở dự án riêng `agent_rf`, giữ các báo cáo bài học cũ ở ngoài dự án.
- Bộ trích 21 đặc trưng `features_v1_course`, định danh SHA-256, bằng chứng và lỗi PE rõ ràng.
- Manifest nguồn/nhãn và phép chia E2, giữ g2 làm holdout, giữ nguyên nhóm nguồn lành tính.
- Random Forest 200 cây, seed 198, lưu/nạp mô hình, CV trên dev và báo cáo test có kiểm tra rò rỉ.
- CLI để inventory, chia tập, trích feature, học, đóng băng, đánh giá, phân tích và demo.
- Vòng Agent giới hạn công cụ và bằng chứng, giữ nguyên dự đoán RF; backend fixture và adapter Ollama. Kết quả DIE/YARA nhận dạng được có tóm tắt số đếm và mã bằng chứng riêng; đầu ra thô ở lại cục bộ.
- Báo cáo Markdown/JSON và trace JSONL, hướng dẫn VMware FLARE VM, script dev không tự mở test.

## Bằng chứng kiểm chức năng

Mốc mới nhất: **415 test qua trong 189,82 giây**, exit 0, `runs/pytest_schema_full_20261123`. Schema mode có 38 test mới, tập trung 117 test/55,69 giây; capture có 10 test và kiểm exec giống guest. Updater/rollback, bốn nhánh HTTP runner fixture, PS5 và ZIP cuối qua; review độc lập không thấy lỗi quan trọng. Xem transport schema; chưa phải metric hay bằng chứng model thật đã tuân thủ schema.

Mốc trước: **362 test qua trong 164,89 giây**, exit 0, `runs/pytest_inventory_full_20261123`; tập trung 140 passed/32,00 giây. Inventory patch đã chạy trong guest, quảng bá đúng ba tool nhưng native response không tạo action.

Mốc trước: **320 test qua trong 153,69 giây**, exit 0, `runs/pytest_live_review_full_20261123`; 25 ca policy mới, 98 test tập trung/22,74 giây. Gói đó đã chạy thật trong guest và bộc lộ lỗi quảng bá YARA chưa cấu hình. Các test fixture không phải quality metric của SLM hoặc malware.

Mốc trước cho CPU backend/CLI: **295 test qua trong 199,80 giây**, exit 0, tại `runs/pytest_ollama_cpu_full_20261123`. Có 23 ca CPU strict boolean, native tools/JSON mode và cấu hình CPU, dùng fixture/HTTP giả.

Stage 2 của kit portable cũng đã qua mock trên root: server sẵn sàng thành công; từ chối JSON có `ready` là chuỗi `"true"`; từ chối model có VRAM khác 0; khôi phục biến môi trường cha và chỉ dừng đúng tiến trình do stage sở hữu khi thất bại. Các kiểm tra Start-Process/HTTP này đều dùng mock, không khởi chạy binary Ollama trên host. Xem kit CPU trong VM để đối chiếu phạm vi thực thi và checksum.

Mốc trước cho consumer/dispatcher/report RF import: root chạy toàn bộ **272 test qua trong 176,66 giây**, exit 0, tại `runs/pytest_agent_import_final_20261122`. Consumer có 23 test và integration có 12 test kiểm tương thích producer/hash/schema/version/sidecar/score/prompt filter. [Gói tích hợp Agent](AGENT_IMPORT_INTEGRATION.md) đã được kiểm update, idempotence, local edit, rollback và hai DEV fixture. Sau đó, log đồng hồ guest lúc 00:00:09 ngày 23/11/2026 xác nhận updater và scripted smoke thật đã qua; live Ollama còn chờ. Các mốc 213/15/9 trước được giữ theo lịch sử, không thay bằng metric malware.

Mốc 213 test trước đó ngày 22/11/2026: root chạy `python -m pytest -q --basetemp PROJECT_ROOT\agent_rf\runs\pytest_import_kit_final_20261122`, kết quả **213 test qua trong 112.57 giây**, exit0. Worker trước đó chạy 213 test trong 116.19 giây. Các lượt này chỉ dùng fixture vô hại để kiểm chức năng phần mềm. Log guest bổ sung đã xác nhận updater, parser DIE/FLOSS và phép thử import chạy xong với dữ liệu thật; kết quả DEV được ghi riêng bên dưới, không lấy số liệu fixture làm hiệu quả malware. Gói cập nhật và kiểm payload ghi checksum và bằng chứng guest. Các mốc trước được giữ để truy vết.

Kiểm riêng helper audit JSON/CSV mới, không sửa code core: root chạy **15 test qua trong 1,88 giây**, cùng hai ca kiểm Python payload của PS1 và PowerShell AST; xem [hướng dẫn audit](RF_IMPORT_AUDIT.md). Sau đó, log guest lúc **23:20:05 ngày 22/11/2026** xác nhận audit metadata thật đã qua: 45 DEV, 95 holdout metadata, 15 vocabulary và 7 lỗi baseline được sửa. Đây là kiểm tính nhất quán báo cáo đã lưu, không tái tạo token từ EXE hoặc fit RF. Mốc toàn bộ 213 test được giữ riêng ở trên.

Log guest lúc **23:37:44 ngày 22/11/2026** xác nhận [fit candidate thật](RF_IMPORT_CANDIDATE.md): 45 train, 21 + 35 = 56 feature, schema `features_v2_import_presence_v1`, status `candidate_not_frozen`. Cả 45 decision round-trip giống nhau, tolerance score `1e-12`. Đây là kiểm lưu/nạp artifact; không phải CV hoặc metric accuracy mới. Baseline và 95 holdout được giữ nguyên.

Ở mốc ban đầu với mã nguồn tương ứng commit `d5a5879`, người điều phối chạy lại:

```powershell
.\.venv\Scripts\python.exe -m pytest -q --basetemp runs/controller_final_20261122/pytest_tmp
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m agent_rf --help
.\.venv\Scripts\python.exe -m agent_rf demo --output runs/controller_final_20261122/demo
```

Kết quả: **140 tests passed trong 21,72 giây**, `No broken requirements found`, demo trả mã 0. CLI help đã được kiểm ở vòng trước. Pytest dùng thư mục tạm riêng trong workspace để tránh lỗi quyền dọn TEMP chung trên Windows. Kiểm thử gồm PE fixture 32/64-bit tự tạo, cấu trúc lỗi, nhãn/dữ liệu rò rỉ, artifact model, controller/công cụ, CLI và HTTP giả cục bộ.

Rà soát cuối đã bổ sung các kiểm tra: khớp toàn bộ fingerprint split khi freeze; xác minh hash trên chính buffer trước parser; bảo vệ đường dẫn mẫu ở mọi vai trò; phân biệt kết quả DIE/YARA có phát hiện, không phát hiện và sai định dạng; giữ nguồn gốc fixture trong train/CV; từ chối ghi đè báo cáo; trả `model_error` có báo cáo khi artifact tin cậy bị hỏng. Số đếm bằng 0 của một công cụ không chứng minh tệp lành tính.

Vòng rà soát lại xác nhận năm mục đầu và phát hiện thêm lỗi giải mã artifact joblib bị cắt dở. Người điều phối tái hiện ba trường hợp cắt còn 3/4/7 byte bằng test đỏ, sửa riêng ranh giới nạp artifact để chuẩn hóa lỗi giải mã, rồi kiểm lại năm ca corrupt/truncated và toàn bộ 140 ca. Không mở thêm vòng rà soát tổng thể.

Demo dùng **bảng số tổng hợp và PE fixture chỉ chứa dữ liệu**, có `domain=synthetic_fixture`, `backend=fixture_backend`. RF trong demo là sklearn thật, nhưng dữ liệu này không đo khả năng phát hiện mã độc. Không sử dụng score demo làm số liệu đồ án.

Đã dựng thêm một venv Python 3.12 sạch và cài từ 23 wheel cục bộ bằng `--no-index`, sau đó cài project bằng `--no-build-isolation --no-deps`. Điều này kiểm khả năng cài offline trên Windows x64/Python 3.12, chưa phải kiểm trong guest FLARE VM.

## Tình trạng kiểm trong lab

| Hạng mục | Trạng thái |
|---|---|
| VMware FLARE VM | Log người dùng ngày 22/11/2026 lúc 20:42 xác nhận Python 3.12.10 x64, cài offline, pip check và demo thành công; chưa truy cập guest trực tiếp |
| Bộ 60 EXE của GV | Đã có manifest reviewed theo log guest lúc 21:26, nhãn từ nguồn GV đã xác nhận; chưa trực tiếp đọc CSV/hash từng file trong guest |
| 80 EXE Windows đối chứng | Log guest lúc 21:26 báo chọn đủ 80, helper kiểm hash/copy và xuất dataset 140 mẫu thành công; Windows build 19045 |
| Feature/RF trên dữ liệu môn học | Baseline guest fit 45 dev/CV 3 fold: TP11, FP3, TN27, FN4, F1=75.86%, Accuracy=84.44%. Run tuning `rf-dev-tuning-0ffb49223c0e47fb8f4b2fbad1826e7a` tái hiện baseline nhưng nested thành TP11, FP4, TN26, FN4, F1=73.33%, Accuracy=82.22%; full-dev selection vẫn chọn baseline. Chưa có metric E2/test |
| Model điều phối Ollama | Người dùng đã chọn CPU trong FLARE VM, endpoint loopback `127.0.0.1:11434`; không có dịch vụ host hoặc kết nối host–VM cho backend. Kit offline đã chuẩn bị runtime portable v0.40.17 và `qwen2.5:3b-instruct` với manifest/blob đã pin. Adapter/CLI qua test và stage 2 qua mock; chưa khởi động server hoặc gọi SLM thật trong guest. Chi tiết tại OLLAMA_CPU_VM.md |
| DIE/FLOSS/capa/YARA | Updater đã `applied`, smoke passed và fresh import đúng, backup `tool-parser-fix-a2f572dd20bb441baa3187f4cb48c200`. Pair run `static-pair-d9f2b782c0d74a45bb4b7d6660d92bea`: cả 6 tool status và parse status đều `ok`; DIE Unknown=1/inconclusive ở cả hai, capa 16/20 rule, FLOSS 151/169 static + 1 decoded mỗi mẫu, stack/tight=0. Lỗi trộn kênh cũ được giữ trong lịch sử chẩn đoán. YARA chưa có rules duyệt |
| Đặc trưng bổ sung/ablation | Run `rf-dev-imports-a7c66e915d174cc38d8e667b5879dd85` tái hiện baseline, nested TP15/FP0/TN30/FN0; Precision/Recall/F1/Accuracy=1.0, FPR=0.0 trên 45 DEV. Cả 3 outer fold và full-dev selection chọn import presence, gate đạt. Run này chỉ ghi báo cáo; candidate được fit ở run riêng bên dưới. Đây vẫn là thăm dò cùng nguồn sau adaptive DEV reuse, chưa có metric ngoài lab/test |
| Audit báo cáo import | Guest lúc 23:20:05 xác nhận `rf-import-audit-2d3f67c4727940d785f036b8e795d28f`, status `saved_report_audit_passed_no_model_published`, 15 vocabulary đã kiểm, 7/7 lỗi baseline được sửa và union outer có 35 token. Chỉ đọc metadata; không đọc/stat/resolve source, gọi analyzer, fit RF hoặc mở 95 test. Chi tiết token và giới hạn tại [RF_IMPORT_AUDIT.md](RF_IMPORT_AUDIT.md) |
| Candidate import cố định | Guest lúc 23:37:44 ngày 22/11/2026 xác nhận run `rf-import-candidate-6e179a4e5aa941f9a07ddbc6de523881`, model `rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2`, 45 train/56 feature/schema riêng; 45 round-trip decision giống nhau, tolerance score 1e-12. Status `candidate_not_frozen`, baseline được giữ, 95 test chưa mở. Hash artifact/metadata tại [RF_IMPORT_CANDIDATE.md](RF_IMPORT_CANDIDATE.md); consumer Agent đã qua scripted smoke guest, chưa có live backend |
| Updater và smoke Agent import | Đồng hồ guest lúc 00:00:09 ngày 23/11/2026: updater `applied`, hash 3 module khớp kit, candidate preflight/fresh imports qua; backup `agent-import-update-ede5c2b158284a86b74a87d367452024`. Run `agent-import-dev-smoke-0038657d929147f59abce7c768504d16` dùng `fixture_backend`, status `dev_in_sample_functional_smoke`, hai workflow `completed`; SHA `2b18c3d08b00...` score 0.9/pred 1 và `b63e053ca2a1...` score 0.085/pred 0. Pre/post source hash đúng, model/JSON SHA không đổi, `held_out_sources_opened=0`. Đây là kiểm chức năng in-sample, không phải CV mới hoặc live ReAct; xem [AGENT_IMPORT_INTEGRATION.md](AGENT_IMPORT_INTEGRATION.md) |

Chi tiết bằng chứng guest nằm tại demo đầu tiên trong FLARE VM. Mốc này xác nhận kiểm chức năng trong VM, chưa phải thực nghiệm phân loại trên dữ liệu môn học.

Bổ sung chuẩn bị dữ liệu: `scripts/create_manifest.py` tạo bản nháp nhãn unknown, inventory và báo cáo bản sao theo SHA-256. Ba test mới kiểm thư mục lồng nhau, giữ nhãn chưa duyệt, khử trùng metadata mà không xóa mẫu và chặn output trong cây mẫu. Toàn bộ **143 test qua trong 22,63 giây** trên fixture; khối PowerShell chứa đúng script cũng chạy được bằng Windows PowerShell 5.1 trên fixture. Người dùng đã chạy khối lệnh trong guest và gửi kết quả thành công; xem [inventory guest](VM_INTAKE.md). Một lượt test trước đó dùng basetemp có thư mục cha chưa tồn tại bị lỗi setup; chạy lại với đường dẫn hợp lệ cho kết quả trên.

## Quyết định triển khai và giới hạn

1. Tạo repo riêng trong workspace vì thư mục gốc chưa là repo. Nếu cần đổi bố cục sau này, phải cập nhật đường dẫn tài liệu/lệnh.
2. Dùng kế hoạch đã được người dùng duyệt để triển khai tiếp, giữ phạm vi một hướng RF. Nếu yêu cầu đổi, điều chỉnh code và các phép thử tương ứng.
3. Chỉ kiểm fixture vô hại trên host, để mẫu thật cho VM. Giới hạn là chưa có kết quả lab cuối cùng.
4. Dùng VMware FLARE VM theo xác nhận của người dùng, không đổi cấu hình VMware/firewall/antivirus. Người dùng đã chọn chạy Ollama bằng CPU trong guest, không triển khai backend trên host hoặc mở mạng host–VM. DIE/capa/FLOSS đã có kết quả đọc được trên hai DEV case; live Agent bằng SLM và các phần còn lại vẫn cần kiểm.
5. Chia phần RF và Agent theo giao diện cố định, triển khai các module độc lập. Nếu đổi schema, phải cập nhật cả bên tạo và bên dùng rồi chạy lại kiểm thử.
6. Mỗi bản model/metadata ghi vào đường dẫn mới, giữ bản trước. Đổi lại, khi học lại phải chọn tên artifact/thư mục run mới; tiến trình bị ngắt đột ngột có thể để lại reservation, khi đó dùng đường dẫn mới thay vì ghi đè.
7. Đóng lỗi artifact bị cắt dở bằng bản sửa trực tiếp có hồi quy sau lần rà soát lại. Nếu cách chuẩn hóa lỗi quá rộng, có thể làm thông báo lỗi nạp kém chi tiết; chỉ bao quanh bộ giải mã joblib, vẫn giữ kiểm schema ở ngoài và giữ nguyên nguyên nhân exception cục bộ.

## Bước tiếp theo

Audit guest lúc 23:20:05 đã qua 15 vocabulary/45 OOF, 7 lỗi được sửa và 35 token trong union outer; chi tiết ở [báo cáo audit](RF_IMPORT_AUDIT.md). [Fitter candidate riêng](RF_IMPORT_CANDIDATE.md) đã triển khai, worker kiểm 9 test qua trong 28,88 giây; root chạy nguyên kit trên producer fixture, xác nhận fit/reload, bảo toàn input và không mở 95 đường dẫn holdout chưa tồn tại. ZIP/launcher đã được kiểm hash/CRC/AST và khớp payload được test. Sau đó, fit candidate thật trong VM lúc 23:37:44 ngày 22/11/2026 thành công với 56 cột; updater và [scripted smoke consumer Agent](AGENT_IMPORT_INTEGRATION.md) đã qua theo đồng hồ guest lúc 00:00:09 ngày 23/11/2026. Live backend/freeze/test chưa hoàn thành.

Đã có [RF baseline/CV nội bộ](VM_RF_BASELINE.md), 7 lỗi OOF và đầu ra [đối chiếu 2 dev case](VM_CV_PAIR.md). [Phép thử 8 RF config/nested CV dev](RF_DEV_EXPERIMENT.md) đã chạy trong guest và cho kết quả âm: Recall giữ nguyên, thêm 1 FP, F1 giảm; giữ nguyên baseline và dừng mở rộng parameter search trong vòng này.

Log trong `Pasted text.txt`, attachment `LAB_LOG`, đã xác nhận gói cập nhật và [pair parser](VM_CV_PAIR.md) chạy xong trong guest. [Phép thử import presence](RF_IMPORT_EXPERIMENT.md) đạt gate thăm dò với nested F1=1.0 trên 45 DEV; run thử này chỉ ghi báo cáo và giữ baseline. Candidate được fit ở run riêng lúc 23:37:44 ngày 22/11/2026; consumer schema mới sau đó đã được cập nhật và kiểm bằng FixtureBackend trong guest. Đây là dữ liệu cùng nguồn sau adaptive DEV reuse, không phải hiệu quả ngoài lab hoặc trên 95 test.

Log audit thật trong `Pasted text.txt`, attachment `LAB_LOG`, xác nhận run `rf-import-audit-2d3f67c4727940d785f036b8e795d28f` đã qua lúc 23:20:05. Fingerprint split vẫn là `9aa8fc83c55e1ecf0e901675fb18401a535b2c41280c56d54b0998ceca0ea347`. `GetComputerNameA`/`GetModuleFileNameA` mỗi token có ở 15 dương/0 âm, `RegSetValueExA` ở 10 dương/0 âm; sáu API Wininet ở 15 dương/13 âm mỗi token và `qsort` ở 0 dương/16 âm có cờ CRT. Các quan sát này chưa chứng minh causal RF importance hoặc loại bỏ thiên lệch nguồn/template/build. Hai FN được sửa có score 0.545 gần threshold 0.5; đó là model score chưa được hiệu chuẩn thành độ tin cậy. Full-dev metrics vẫn là selection CV optimistic.

Bước tiếp theo là **chạy bản sửa inventory trong FLARE VM**. Kit cập nhật tools/backend/agent theo hash có backup, giữ RF/model/DEV đã chọn và session CPU đã kiểm. YARA không có rules bị loại khỏi tool schema; controller cũng chặn tool không có trong inventory. Tool hiện hữu vẫn có thể chạy lỗi. Valid citation IDs và proposal bị bác được ghi rõ, không biến claim model thành bằng chứng đúng.

[Consumer candidate và đường đi RF trong Agent](AGENT_IMPORT_INTEGRATION.md) đã có scripted smoke và hai live Ollama run trên cùng DEV: một finish sớm, một chọn tool thiếu rồi bị từ chối evidence. Candidate vẫn `candidate_not_frozen`, 95 source/vector test chưa mở; chưa freeze/test hoặc hoàn thành toàn bộ đồ án. Không dùng các run training này làm accuracy. Bản sửa inventory mới được kiểm fixture, đang chờ log guest.

Bằng chứng host trước đó vẫn giữ nguyên: root xác nhận 213 test qua trong 112.57 giây; updater đã kiểm trên source cũ trong ZIP offline về backup, fresh import, idempotence và bảo toàn local edit; pair payload qua 6 response giả, import payload chạy trọn 45 PE fixture với 95 đường dẫn test không tồn tại và chỉ tạo JSON/CSV; PowerShell 5.1 parse script/launcher không lỗi. Không chạy mẫu/analyzer thật trên host.
