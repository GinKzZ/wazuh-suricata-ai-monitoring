# Quy Trình Vận Hành Snapshot Hạ Tầng Lab (KVM / Cockpit)

Tài liệu quy định 5 mốc thời điểm chụp Snapshot bắt buộc và các quy tắc vận hành trên MiniPC (`ttdatn`) nhằm đảm bảo tính toàn vẹn, độc lập và khả năng tái lập cho thực nghiệm đối chứng **B0 vs B1**.

---

## 1. Năm Mốc Chụp Snapshot Bắt Buộc (Áp dụng cho VM1 & VM2)

| STT | Tên Snapshot chuẩn | Thời điểm thực hiện | Mục đích & Giá trị sử dụng |
| :--- | :--- | :--- | :--- |
| **1** | `01_clean_base` | Ngay sau khi cài xong Ubuntu Server, đồng bộ múi giờ chuẩn, cấu hình mạng Tailscale, tạo tài khoản nhóm và gắn xong SSH public key cho 4 thành viên. | Điểm quay lui an toàn nhất nếu quá trình cài đặt Wazuh hoặc Suricata ở bước sau bị lỗi gói phụ thuộc hoặc tràn cấu hình. |
| **2** | `02_services_installed` | Sau khi cài xong Wazuh All-in-one trên VM1, cài xong Suricata + HTTP/SSH lab trên VM2, và đã xác nhận 1 dòng log mẫu đi thông qua được pipeline. | Mốc khởi đầu sạch cho giai đoạn phát triển rule (16 ca dev) và đối chiếu cho biên bản cài đặt tái lập ở Tuần 14. |
| **3** | `03_b0_baseline_locked` | Trước khi chạy 32 ca kiểm thử cuối cho cấu hình **B0**: bộ rule mặc định đã khóa phiên bản, thư mục FIM trên VM1 đã quét xong baseline ban đầu, và tệp `alerts.json` hoàn toàn trống. | Đảm bảo 32 ca chạy B0 diễn ra trên môi trường tinh khiết; nếu pipeline gặp sự cố giữa chừng, chỉ cần revert về mốc này là chạy lại được ngay mà không bị dính cảnh báo cũ. |
| **4** | `04_b1_tuned_locked` | Sau khi nhóm đã thêm/sửa xong **2 rule Suricata** (trên VM2, đã kiểm tra bằng `suricata -T`) và **2 rule/cấu hình Wazuh** (trên VM1), đồng thời đã dọn sạch toàn bộ log của đợt chạy B0. | Đóng băng trạng thái chuẩn của **B1** để chạy trọn vẹn 32 ca kiểm thử cuối trên cùng điều kiện đầu vào với B0. |
| **5** | `05_final_defense_ready` | Vào Tuần 14–15 sau khi hoàn tất toàn bộ thực nghiệm, đã kiểm tra kịch bản demo offline và lưu sẵn dữ liệu mẫu. | Dự phòng rủi ro trong buổi bảo vệ Tuần 16 — nếu thao tác demo trực tiếp lỡ làm sai lệch trạng thái VM, có thể khôi phục nguyên trạng trong vài giây. |

---

## 2. Ba Quy Tắc Vận Hành Trên KVM (`ttdatn`)

1. **Không chụp Snapshot giữa từng ca trong 48 ca:**
   * Mỗi lần chụp snapshot QCOW2 sẽ tạo thêm một tệp delta trên ổ cứng SSD của MiniPC.
   * Với 64 lượt chạy B0/B1, sử dụng script dọn log/reset trạng thái hoặc chờ hết cửa sổ tương quan (kèm *control event*) để tách ca thay vì revert snapshot liên tục.

2. **Luôn đồng bộ lại đồng hồ hệ thống ngay sau khi Revert Snapshot:**
   * Khi khôi phục một snapshot cũ, đồng hồ hệ thống bên trong VM sẽ bị lùi về thời điểm chụp, gây sai lệch trường `ingest_time` và cửa sổ tương quan SSH/FIM.
   * Sau mỗi lần revert, chạy ngay lệnh ép cập nhật thời gian trên VM:
     ```bash
     sudo systemctl restart systemd-timesyncd && timedatectl status
     ```

3. **Thao tác tạo Snapshot qua Cockpit hoặc CLI `virsh`:**
   * **Giao diện Web Cockpit (`https://100.78.27.93:9090`):** Vào **Virtual Machines $\rightarrow$ chọn VM $\rightarrow$ tab Snapshots $\rightarrow$ Create snapshot** (đặt đúng tên chuẩn ở bảng trên).
   * **Qua Terminal trên Bastion Host (`ttdatn`):**
     ```bash
     virsh snapshot-create-as --domain <tên-vm> --name "03_b0_baseline_locked" --description "Khoa rule mac dinh B0"
     ```