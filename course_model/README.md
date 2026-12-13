# Model dùng cho AgentRF Desktop

Bộ cài nhận diện mô hình `rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2` gồm 200 cây và 56 đặc trưng. Mã nguồn từng mô-đun lõi, mô hình, metadata và cấu hình được đối chiếu với [bản ghi E2 gốc](../Thuc_nghiem_AgentRF/02_Random_Forest/04_E2_goc/release.json).

Kho đã kèm [mô hình đã huấn luyện](rf_import_candidate.joblib) và [metadata](rf_import_candidate.json). Hai tệp giữ nguyên từng byte so với bản đã chấm E2. Người sử dụng không cần sao chép thư mục từ FLARE VM, tải ZIP riêng hoặc huấn luyện lại.

## Cách chuyển sang máy khác

1. Bộ cài đối chiếu mã băm của bản ghi gốc và hai tệp `rf_import_candidate.joblib`, `rf_import_candidate.json`. Chỉ dùng mô hình chính chủ. Tệp joblib có thể thực thi mã trong lúc nạp.
2. Tệp `e2_split.public.csv` giữ 45 dòng DEV và 95 dòng kiểm thử. Nhóm thay duy nhất cột người duyệt bằng `LAB_REVIEWER` để ẩn thông tin cá nhân. Nhóm đã đối chiếu cả 140 dòng với bản gốc sau khi ẩn tên.
3. Dấu vân tay của danh mục bao gồm cả tên người duyệt. Bộ cài tạo bản metadata cục bộ có dấu vân tay mới, giữ nguyên mô hình và không huấn luyện lại. Bộ cài so sánh từng cây và dự đoán trên 32 vector thử trước khi xác nhận cài thành công.
4. Mỗi máy tự tạo đường dẫn cục bộ và tệp khóa cho giao diện tại `%LOCALAPPDATA%\AgentRF\CourseDesktop\installs`. Bản ghi này phục vụ suy luận. Bản chấm E2 ban đầu và số liệu trong báo cáo vẫn được giữ riêng.

Chỉ sử dụng các tệp có mã SHA-256 tương ứng bên dưới.

| Tệp gốc | SHA-256 |
|---|---|
| `release.json` | `166315595bb3b035677c3f7a1e310ed90542de4948e3fb9e5027cd7154ce7159` |
| `rf_import_candidate.joblib` | `e99b58b5ef1dd765417927191d26ddf84884cd1387f4be1d75914cf4d47e1756` |
| `rf_import_candidate.json` | `f8821204e9f97060dd96c24df8de437d33d4d146847583887ee23459cea4dee6` |

## Phạm vi chạy thử

Dùng [hướng dẫn cài và mở ứng dụng](../README.md) từ thư mục gốc. Tùy chọn `-Demo` chỉ kiểm thử bằng dữ liệu tổng hợp. Không dùng kết quả demo để đánh giá E2. Tùy chọn `-Agent` chuẩn bị thêm công cụ và môi trường suy luận cục bộ. Luật YARA được tạo dưới dạng bản nháp. Cần rà soát và thử luật với các mẫu đối chứng trước khi sử dụng.
