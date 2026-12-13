# Tích hợp RF import candidate vào Agent

## Artifact thật đã nhận

Log guest23:37:44 ngày22/11/2026 xác nhận model `rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2` tại run `rf-import-candidate-6e179a4e5aa941f9a07ddbc6de523881`:45train,21base+35import=56feature, schema `features_v2_import_presence_v1`,45roundtripdecision khớp,tolerance1e-12. JoblibSHA `e99b58b5ef1dd765417927191d26ddf84884cd1387f4be1d75914cf4d47e1756`; metadataSHA `f8821204e9f97060dd96c24df8de437d33d4d146847583887ee23459cea4dee6`. Statuscandidate_not_frozen,95test chưa mở.

## Phạm vi tích hợp

Agent tiếp tục dùng bộ trích PE 21 cột; consumer cho candidate 56 cột đã được tích hợp và kiểm bằng scripted smoke trong guest, không thay schema/train/evaluate baseline. Công cụ `predict_rf` giữ score/decision cùng evidence/trace. Người dùng đã chọn bộ điều phối Ollama chạy bằng CPU trong FLARE VM; gói offline đã chuẩn bị nhưng lần chạy live trong guest còn chờ. Không triển khai dịch vụ trên host, đổi mạng hoặc gọi API có phí. Xem hướng dẫn CPU.

## Hợp đồng và quy trình triển khai

1. Tạo `src/agent_rf/import_candidate.py`, test `tests/test_import_candidate.py`. PublicAPI `load_import_candidate(path)->bundle`, `predict_import_candidate(bundle, sample:Path, measured:dict)->dict`. Consumer tựchứa trong package; không dựa vào script huấnluyện/kitfolder. Đọc đúngschema56(21+vocab),sidecar khớpbundle, encoder/parser/NumPy/sklearn versions,classes0/1,featureorder vàRFsettings như artifactproducer. Metadata source paths chỉkiểmlexical; không mở45filetrain lúcload.
2. Dựđoán: lấyraw của đúngsample cógiớihạn20MiB, kiểmSHA khớp measuredPE trướcparser; đo import token trên chínhraw đãhash, kiểm DLL/importcount, dùngvocabulary trongmodel; khôngfit/đổi từđiển. Kếtquả gồmscore/decision/modelID/domain/schema/status cùngfeaturecount vàimportcount; không gửi toànbộtoken hoặc nhãntrain choSLM.
3. Sửa `tools.py` dispatch dựa trênsidecar.schema_version đãbiết. Candidate thiếu/hỏng/mismatch đượcghi model_error; không fallbackmodel khác. Baseline21 cột vẫn dùngloader hiệncó. Sửa `agent.py` thêmRFschema/count/status vàlimitationcandidate trongreport, giữschemaPE21 riêng; statusworkflowcompleted chỉ làchạyxong, không làhiệuquảphânloại.
4. Test compatibility bằngartifact từproducerfixture, so score consumer/producer; hash/PE/importfailure dừng, từchối featureorder/version/sidecarwrong. TestAgent dùngcandidate report/evidence/score giữnguyên, baseline cũ vẫnqua. Chạyfullsuite vì thaycore; ràsoát độc lập.
5. Đónggói updater3module vớihashcũ/mới,compile/smoke trướcmutation,backup vàatomicreplace; khôngđè localedit. ChạyAgent trên2dev đãđịnh đểkiểm đườngđidữliệu, backendfixture đượcghi rõ làscripted, chưacoi làliveReAct hoặc validationaccuracy. Candidateartifact kiểmhash nhưtrên; outputmới,95test giữngoài.

MẫuEXE/côngcụparser ởVM. Nếu chọnOllama trênhost, chỉ gửiJSONđãlọc bằngkếtnốilab đượcgiớihạn, modelkhôngđược shell hay fileEXE. Cần chốtvịtrímodel/cấuhìnhkếtnối trước buổi chạybackendthật; không đổi antoànmạng để vượt bước này.

## Kết quả triển khai và kiểm

Đã có consumer trongpackage, dispatcher táchschema vàreport/trace lưu `rf_schema_version`, `rf_feature_count`, statuscandidate. Header `schema_version` vẫn chỉbộtríchPE21cột; modelRF dùng21+vocab. ContextSLM tiếp tụcchỉ nhậnRFscore/decision vàobservation đãlọc; khônglộvocab/trainlabels/paths.

Root táihiện/sửa guard sidecar thiếu/lạ/non-string, trảmodel_error trướcloader; legacy khôngsidecar vẫn đượcgiữ. Worker kiểm23consumer tests vàroot kiểm12integration tests. Lầnfullsuite cuối của root: **272passed trong176.66giây**, exit0; `runs/pytest_agent_import_final_20261122`. Mốc270test trước bổsung2case kiểu dữliệu đượcgiữ riêng, khôngdùng làm mốc cuối.

Góiupdate đượckiểm bằngprojectfixture lấy source cũ từZIP offline,tools từbảnsửaDIE/FLOSS vàartifactproducerPEfixture: update/freshimports/backup/idempotent đềuqua, localeditđượcgiữ, lỗiimport đượcchèn đểkiểm rollback. Smoke2devfixture khớp directpredict vàreport/trace, model/data/split giữbytehash,95holdout khôngtồn tại. Backend ởbước này làFixtureBackend cókịchbản; khônglàliveReAct, khôngđoaccuracy.

## Gói cập nhật FLARE VM

- ZIP: `PROJECT_ROOT\outputs\AgentRF_agent_import_20261122.zip`,20.446byte.
- SHA-256: `3985f59d86a906ee3349f555dd040ff88516274955c6d99be9109a3eac2fa850`.
- Khối chạy giao riêng: `PROJECT_ROOT\outputs\CHAY_AGENT_RF_IMPORT.txt`.

ChépZIP vào `C:\Lab\AgentRF` trongVM, mởfileTXT trênhost vàsaochép nguyênkhối vàoPowerShellVM. Launcher kiểmZIP vàmọifile trướcchạy. Updater preflightartifact e99.../metadataf882... trướcjoblibload, kiểmpayload đãhash, giữunknownlocaledit,backup3module, atomicreplace vàrollbackcácfile do nóthay. Script2 kiểmđườngđidữliệu trên2approveddev đãđịnh; khônggọianalyzer/LLM, khôngfit/freeze/test. Console có `AGENT IMPORT DEV SMOKE READY`.

## Kết quả cập nhật và scripted smoke thật trong guest

Log người dùng xác nhận theo **đồng hồ guest: 23/11/2026 lúc 00:00:09**. Đây là timestamp của VM được ghi trong log.

Updater trả `applied`, `candidate_preflight=passed` và `fresh_imports=passed`. Hash của cả 3 module `import_candidate.py`, `tools.py`, `agent.py` khớp gói đã công bố. Bản sao trước cập nhật được giữ tại:

```text
C:\Lab\AgentRF\runs\agent-import-update-ede5c2b158284a86b74a87d367452024
```

Smoke lưu tại `C:\Lab\AgentRF\runs\agent-import-dev-smoke-0038657d929147f59abce7c768504d16`, có `status=dev_in_sample_functional_smoke`, `backend=fixture_backend`. Model vẫn là `rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2`, schema `features_v2_import_presence_v1`, 56 feature gồm 35 import. SHA-256 joblib `e99b58b5ef1dd765417927191d26ddf84884cd1387f4be1d75914cf4d47e1756` và metadata JSON `f8821204e9f97060dd96c24df8de437d33d4d146847583887ee23459cea4dee6` giữ nguyên.

| DEV case / SHA-256 (12 ký tự đầu) | RF score của candidate fit 45 DEV | Prediction | Workflow |
|---|---:|---:|---|
| `bienthe_g1_12.exe` / `2b18c3d08b00` | 0.9 | 1 | `completed` |
| `lanhtinh_05.exe` / `b63e053ca2a1` | 0.085 | 0 | `completed` |

Cả hai case ghi `sample_hash_verified_before_after=true`; SHA mẫu và báo cáo khớp kiểm tra của smoke. Log ghi `held_out_sources_opened=0`. Baseline được giữ, candidate vẫn `candidate_not_frozen` và 95 source/vector test chưa mở; không gọi analyzer, fit lại RF hoặc chạy mẫu EXE.

Đây là **kiểm chức năng trên hai mẫu nằm trong tập train DEV**. `FixtureBackend` là kịch bản xác định, không phải live ReAct/Ollama. `completed` mô tả workflow đã chạy xong; hai score này không phải score OOF, accuracy/CV mới hoặc xác suất mã độc đã hiệu chuẩn. Không ghép chúng vào kết quả nested DEV trước đó hay diễn giải thành hiệu quả trên holdout/ngoài lab.

Phần consumer và đường đi dữ liệu RF trong Agent đã có bằng chứng guest. Người dùng sau đó đã chọn **Ollama chạy bằng CPU bên trong FLARE VM**. Gói offline và hướng dẫn nằm ở Ollama CPU trong VM; kiểm backend thật trong guest còn chờ. Không cần kết nối model trên host hay thay đổi mạng VM.

## Giải thích trước khi chốt nơi chạy

RF đãđượchuấnluyện trongVM. Ollama nếu chạyhost sẽsuy luận mỗi phiênphântích đểchọn tool/đọcobservation/viếtclaim; khôngphải bước chỉtrain mộtlần. Nó dùngVRAM/RAM/CPU vàcóthểảnhhưởng ứngdụngkhác khimodelđangload. RTX3060 được[Ollama liệt kê hỗtrợ](https://docs.ollama.com/gpu), cònmodel/context/driver cụthể cầnkiểm khi triểnkhai.

MặcđịnhOllama bindlocalhost127.0.0.1:11434; VMgọihost cầncấuhìnhkếtnốilabriêng, tránhcoi127.0.0.1 trongVM làhost. Xem[FAQchínhthức](https://docs.ollama.com/faq). Đây là giải thích thiết kế; bước này không thực hiện cài đặt Ollama/model, thay đổi bind/firewall/mạng VM hoặc gọi API có phí. Các kiểm tra host ban đầu chưa đủ kết luận Ollama hoàn toàn chưa cài trên máy.
