# Quy Trình Vận Hành Dữ Liệu & Đồng Bộ GitHub (Nhóm K, L, P, H)

Tài liệu quy định luồng truyền tải dữ liệu thực nghiệm qua mạng nội bộ ảo **Tailscale** và quy tắc đồng bộ mã nguồn, bộ luật, dữ liệu sạch lên **GitHub** cho cả 4 thành viên.

---

## 1. Nguyên Tắc Tách Luồng (Hybrid Workflow)

Để tránh xung đột tệp (merge conflict) trên các file log lớn và ngăn phình dung lượng `.git`, nhóm tách bạch hai kênh giao tiếp:

* **Kênh Tailscale (`rsync` / `scp` + `sha256sum`):** Dùng để truyền dữ liệu thô (`.pcap`, `eve.json`, `auth.log`, `alerts.json`) qua lại giữa **VM2 $\leftrightarrow$ VM1 $\leftrightarrow$ Máy cá nhân (K)** trong quá trình chạy thực nghiệm.
* **Kênh GitHub (`main` / `dev` / `feat/*`):** Dùng để quản lý 100% mã nguồn, cấu hình, bộ rule (`B0`/`B1`), `manifest.json`, và đóng gói các bộ dữ liệu đã chốt sạch theo từng mốc cho **H** và hội đồng nghiệm thu.

---

## 2. Luồng Chạy Dữ Liệu & Đồng Bộ Qua 5 Giai Đoạn

| Giai đoạn | Môi trường & Phụ trách | Luồng xử lý dữ liệu | Đồng bộ lên GitHub |
| :--- | :--- | :--- | :--- |
| **1. Sinh dữ liệu & Phân tích mạng** | **VM2** (P) | Tạo 24 ca mạng (`N1`, `N2`), bắt gói tin bằng `tcpdump` ra `.pcap`, chạy Suricata offline (`suricata -r`) xuất ra `eve.json`. | Đẩy 2 rule Suricata (`rules/`), script tạo traffic (`scripts/generators/`), 24 file `.pcap` + `eve.json` (`data/raw/network/`) và phần manifest lên nhánh `feat/p-suricata` $\rightarrow$ merge vào `dev`. |
| **2. Hợp nhất SIEM & Dữ liệu Host** | **VM1** (L) | Nhận `eve.json` từ VM2 (qua Wazuh Agent hoặc chế độ batch kèm checksum); chạy 24 ca host (`H1` FIM, `H2` SSH burst) và xuất tệp cảnh báo hợp nhất `alerts.json`. | Đẩy cấu hình Wazuh (`configs/`), 2 rule/cấu hình tinh chỉnh (`rules/`), log/checksum host (`data/raw/host/`) và `alerts.json` đã khóa từng đợt chạy B0/B1 lên `feat/l-wazuh` $\rightarrow$ merge vào `dev`. |
| **3. Chuẩn hóa & Chấm điểm Oracle** | **Arch Linux** (K) | Kéo `alerts.json` (từ VM1) và `eve.json`/`.pcap` (từ VM2) qua Tailscale; chạy script Python nạp tuần tự theo offset, khử trùng lặp ra `events.jsonl`, `cases.csv` và chạy `oracle.py` chấm 64 lượt B0/B1. | Đẩy code `collector`, `normalizer`, `oracle` (`scripts/`), dữ liệu đã làm sạch (`data/processed/`), `manifests/` hoàn chỉnh 48 ca và bảng chỉ số B0/B1 (`reports/`) lên `feat/k-pipeline` $\rightarrow$ merge vào `dev` và `main`. |
| **4. Phân tích AI & Giao diện báo cáo** | **Máy cá nhân** (H) | Chạy `git pull origin main` để lấy `events.jsonl` đã sạch, ghép với `ai/runbook.yaml`, gọi LLM API qua cache SHA256 (24 hồ sơ / 36 phản hồi), kiểm tra trích dẫn nguyên văn và dựng web báo cáo. | Đẩy `ai/` (runbook, prompts, 24 profiles, 36 raw outputs, log phí API) và giao diện báo cáo (`reports/`) lên `feat/h-ai` $\rightarrow$ merge vào `dev` và `main`. |
| **5. Kiểm định & Tái lập** | **Máy sạch** (H & K) | Clone thẳng từ nhánh `main` của GitHub, cài `requirements.txt` và chạy lại toàn bộ pipeline ở chế độ offline để nghiệm thu Tuần 14. | Đóng băng nhánh `main` và chụp Snapshot `05_final_defense_ready` trên VM1, VM2 trước buổi bảo vệ. |

---

## 3. Ba Quy Tắc Vàng Khi Làm Việc Với GitHub

1. **Không đẩy file nháp lên Git khi đang dò rule (16 ca Dev):** Trong giai đoạn tinh chỉnh rule trên 16 ca phát triển, truyền file trực tiếp qua Tailscale (`scp`/`rsync`) để thử nghiệm nhanh; chỉ đóng gói và commit dữ liệu lên GitHub sau khi đã khóa rule và chạy hoàn chỉnh **32 ca kiểm thử cuối**.
2. **Đặt tên tệp tách bạch theo `run_id` và cấu hình (`b0` / `b1`):** Mọi tệp trong `data/raw/` và `data/processed/` phải ghi rõ tiền tố đợt chạy (ví dụ `b0_alerts.json` và `b1_alerts.json`) để không ghi đè dữ liệu đối chứng.
3. **Luôn cập nhật `dev` trước khi tạo Pull Request:** Trước khi merge nhánh cá nhân (`feat/*`) vào `dev`, thành viên bắt buộc chạy:
   ```bash
   git pull origin dev
   ```
   để xử lý xung đột ngay trên máy local, đảm bảo nhánh `dev` và `main` trên GitHub luôn ở trạng thái chạy được ngay lập tức.