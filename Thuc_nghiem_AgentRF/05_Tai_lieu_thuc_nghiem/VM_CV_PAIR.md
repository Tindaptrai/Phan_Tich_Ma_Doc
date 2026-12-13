# Hai lỗi CV và công cụ đã tìm thấy trong FLARE VM

Nguồn: log người dùng **22/11/2026 lúc 21:53:50, 22:22:33 và 22:36:37, Asia/Saigon**, cùng log bổ sung `Pasted text.txt` trong attachment `LAB_LOG`. Đã có kết quả analyzer thật, phép thử 8 cấu hình RF không cải thiện, chẩn đoán định dạng đầu ra và lần chạy lại thành công sau cập nhật parser.

Review directory trongguest:

```text
C:\Lab\AgentRF\runs\rf-baseline-021916cece254766b8931bcdf1601463\review-408138ce40a145eea14a5093f9c16804
```

## Bằng chứng chọn hướng cải tiến

| Trường | FN: bienthe_g1_12.exe | FP: lanhtinh_05.exe |
|---|---:|---:|
| Fold | 3 | 3 |
| Đáp án | 1 | 0 |
| OOF score | 0.095 | 0.755 |
| Kích thước | 23552 | 23552 |
| api_proc | 0 | 0 |
| api_anti | 1 | 1 |
| api_net | 6 | 6 |
| so_chuoi | 114 | 120 |
| so_import | 55 | 61 |

Hai score từ cùng model fold3. Để sửaFN bằng threshold đơn lẻ cần t<=0.095; để sửaFP cần t>0.755. Hai điều kiện không đồng thời thỏa, nên chỉ chỉnh threshold không sửa được cả hai lỗi hiện tại. Điều này không chứng minh toàn bộ21feature giống nhau hoặc RF không thể cải tiến.

7lỗiOOF: g1_12/.095,g1_06/.13,g1_05/.25,g1_14/.255; lành05/.755,lành22/.67,lành27/.62. Chọnhai trường hợp theo quy tắc đã định: FNscore thấp nhất, FPscore cao nhất.

## Tool paths từ log

- DIE CLI: `C:\Tools\die\diec.exe`.
- capa: ưu tiên binary `C:\Tools\capa\capa.exe`.
- FLOSS: `C:\Tools\FLOSS\floss.exe`.
- YARA64: `C:\ProgramData\chocolatey\bin\yara64.exe`, chưa có bộ rule được duyệt để gọi.
- PE-bear shim: `C:\ProgramData\chocolatey\bin\PE-bear.exe`.
- pestudio native: `C:\Tools\pestudio\pestudio\pestudio.exe`.

## Khối đối chiếu đã chuẩn bị

Chỉ lấyhai sampleID thuộc45dev, kiểmSHA trướcparser, đối chiếu lại21giá trị vớiCSV, lưu toàn bộimport theoDLL. Gọi DIE/capa/FLOSS qua `StaticTools` với timeout120giây vàcap1MiB/tool, kiểmhash trước/sau và lưuraw cùngstatus. Định dạng chưa nhận dạng hoặc toolfail giữunknown, không biến thành0findings. FLOSS mặc định thống kê cảASCII/UTF16 vàcác nhóm chuỗi giải mã, nên không đối chiếu tổngđếm trực tiếp vớiASCII>=6 của `so_chuoi`. [Tài liệuFLOSS](https://github.com/mandiant/flare-floss/blob/master/doc/usage.md), [capa](https://github.com/mandiant/capa/blob/master/doc/usage.md).

Đây là diagnostic xác định sẵn cho người đánh giá, chưa phải vòngReAct doSLM tự chọn công cụ. Tênfile/nhãn vàrawoutput ởngoài promptAgent. Chưa gọi `predict_rf` để thay scoreOOF bằng model fit45;95test giữngoài parser.

Người điều phối đã kiểm trọnkhối bằngPEfixture +6toolresponse giả, kiểmunknownformat vàchặn testcaseholdout trước khâutool/output. Không chạy binaryanalyzer hoặc mẫu thật trênhost.

## Kết quả chạy thật và nguyên nhân lỗi đọc JSON

Thư mục kết quả lần đầu: `static-pair-d77074b3cc554bba8aaade0637a51e4b` trong review directory trên. Các lỗi và số liệu sau mô tả lần chạy trước cập nhật, được giữ để truy vết.

- capa đọc được cả hai mẫu: FN có 16 rule khớp, FP lành có 20. Các năng lực mạng/registry/file không tự xác định nhãn; số rule nhiều hơn không đồng nghĩa độc hơn. Đây là năng lực suy từ phân tích tĩnh, chưa phải hành vi đã quan sát khi chạy mẫu.
- DIE thoát mã 0 nhưng lớp đọc báo `tool_parse_error`. Đầu ra có đúng 65 ký tự thông báo `Heuristic scan is disabled` trước JSON. JSON có một bản ghi kiểu `Unknown`; phải giữ trạng thái chưa kết luận, không diễn giải là không đóng gói.
- FLOSS thoát mã 0; đầu ra lưu cũ trộn 5.864 ký tự log/progress trước JSON. Phần JSON hợp lệ của FN có 151 static strings, 1 decoded string, 0 stack/tight strings. Đây là số đọc từ báo cáo cũ, chưa phải xác nhận bản sửa đã chạy trong VM.

Mã cũ dùng `stderr=STDOUT`, trộn kênh thông báo vào dữ liệu JSON. Không thể xác định kênh gốc của từng dòng từ báo cáo đã trộn. Bản sửa giữ `output` là stdout và `stderr` riêng, cùng một ngân sách byte và timeout. DIE chỉ loại đúng dòng cảnh báo đã xác nhận nếu nó xuất hiện ở stdout; JSON lỗi, prefix lạ hoặc tài liệu nối tiếp vẫn bị từ chối. Typed `Unknown` được lưu thành `unknown_hits` và `scan_inconclusive=true`.

Bản sửa không bật heuristic, thay database hoặc sửa dự đoán RF. Log stderr chỉ lưu cục bộ, không đưa vào prompt Agent. Quản lý timeout áp dụng cho tiến trình con trực tiếp; chưa có chức năng dọn toàn bộ cây tiến trình nếu một descendant giữ pipe mở.

## Kết quả chạy lại sau cập nhật parser

Log bổ sung xác nhận updater có `module_update=applied`, `candidate_smoke=passed`, fresh process import đúng `C:\Lab\AgentRF\agent_rf\src\agent_rf\tools.py`. Bản cũ được lưu tại `C:\Lab\AgentRF\runs\tool-parser-fix-a2f572dd20bb441baa3187f4cb48c200`.

Pair run mới: `static-pair-d9f2b782c0d74a45bb4b7d6660d92bea` trong review directory nêu trên. Cả 6 lời gọi công cụ có status `ok`; cả 6 kết quả có `parse_status=ok`.

| Kết quả sau sửa | FN: bienthe_g1_12.exe | FP: lanhtinh_05.exe |
|---|---:|---:|
| DIE packer / protector / Unknown hits | 0 / 0 / 1 | 0 / 0 / 1 |
| DIE `scan_inconclusive` | true | true |
| capa rule khớp | 16 | 20 |
| FLOSS static strings | 151 | 169 |
| FLOSS decoded strings | 1 | 1 |
| FLOSS stack / tight strings | 0 / 0 | 0 / 0 |

DIE đã đọc được JSON, nhưng `Unknown` vẫn là **chưa kết luận**, không chứng minh mẫu không đóng gói hoặc lành tính. FLOSS có ngưỡng/nhóm chuỗi khác với ASCII>=6 của `so_chuoi`, nên không đối chiếu trực tiếp 151/169 với 114/120. Số rule capa nhiều hơn ở mẫu FP không tạo thành quy tắc xác định mã độc.

OOF score gốc vẫn là 0.095 cho FN và 0.755 cho FP; khối đối chiếu không gọi `predict_rf`, không fit model và không mở 95 PE holdout. Đây vẫn là chẩn đoán định trước cho người đánh giá, chưa phải vòng công cụ do live Agent tự điều phối.

## Khác biệt danh tính import

FN có thêm `kernel32.dll!GetComputerNameA` và `GetModuleFileNameA`. FP có thêm `advapi32.dll!RegCloseKey`, `RegOpenKeyExA`, `RegQueryValueExA`, `sin`, `sqrt`, `fclose`, `fopen`, `fputs` từ các CRT DLL tương ứng. Số API theo nhóm bỏ mất thông tin danh tính này. Giả thuyết bổ sung là mã hóa sự hiện diện DLL/API với từ điển học từ fold-train; không tạo luật thủ công “có GetComputerNameA là độc”. Xem [protocol import](RF_IMPORT_EXPERIMENT.md).

## Gói cập nhật chuẩn bị cho VM

`scripts/build_vm_import_package.py` tạo gói offline gồm bản cập nhật `tools.py`, khối đối chiếu lại hai mẫu và phép thử import chỉ trên 45 dev. Updater kiểm hash bản cũ từ ZIP offline ban đầu, thử tách stdout/stderr bằng Python child vô hại, sao lưu và thay nguyên tử đúng module trong project. Bản có chỉnh sửa riêng không được ghi đè. Khối pair mới lưu thêm `.stderr.txt` bên cạnh JSON và stdout.

Log mới đã xác nhận updater và pair run ở trên. [Phép thử import](RF_IMPORT_EXPERIMENT.md) cũng hoàn thành ở run `rf-dev-imports-a7c66e915d174cc38d8e667b5879dd85`, tái hiện baseline và đạt TP15/FP0/TN30/FN0 trên 45 nested DEV OOF. Kết quả này vẫn là thăm dò cùng nguồn sau adaptive DEV reuse. Bước tiếp theo là audit đọc-only vocabulary/DF, source audit và paired OOF đã lưu; chưa xuất bản model/schema mới, chưa freeze hoặc đọc 95 file test. Live Agent còn chờ kiểm.
