# Hướng Dẫn Triển Khai & Thực Nghiệm Trên VM1 (Thành Viên L — Wazuh 4.9.x & Host Lab)

Tài liệu cung cấp quy trình lệnh thực chiến trên **VM1 (Ubuntu Server, 4 vCPU, 8 GiB RAM, 60 GiB đĩa)** khi máy chủ hoạt động trở lại, khớp 100% với bộ cấu hình (`configs/wazuh/`), tập luật (`rules/`), bộ script (`scripts/generators/host/`) và pipeline của Khánh (`scripts/run_pipeline.py`).

> **Nguyên tắc phối hợp VM:** Nhắn trước vào nhóm chat trước khi SSH thao tác trên VM1. Sau **mỗi lần Phú revert Snapshot**, bắt buộc đồng bộ lại đồng hồ hệ thống trước khi chạy bất kỳ lệnh nào:
> ```bash
> sudo systemctl restart systemd-timesyncd && timedatectl status
> ```

---

## Bước 1: Chuẩn bị hệ điều hành trên VM1 (Tuần 1–2)

### 1.1. Kiểm tra `rsyslog` (Quan trọng trên Ubuntu 24.04)
Trên Ubuntu 24.04, `/var/log/auth.log` và `/var/log/syslog` có thể **chưa tồn tại** mặc định nếu chỉ chạy `journald`. Kiểm tra và cài `rsyslog` khi thiếu (dùng nhóm `{ ...; }` đúng precedence của bash):
```bash
ls -la /var/log/auth.log /var/log/syslog || { sudo apt update && sudo apt install -y rsyslog; }
sudo systemctl enable --now rsyslog
```

### 1.2. Tạo 3 tài khoản SSH lab & mở mật khẩu **CHỈ trên loopback `127.0.0.1`**
Theo quy tắc bảo mật nhóm, VM tắt đăng nhập SSH mật khẩu qua mạng/Tailscale (`PasswordAuthentication no`). Vì `run_h2_ssh.py` chỉ thử đăng nhập bằng mật khẩu sai và không bao giờ cần biết mật khẩu thật, ta sinh mật khẩu ngẫu nhiên cho 3 tài khoản lab (không lưu mật khẩu cứng trong repo):
```bash
for u in labuser1 labuser2 labuser3; do
  id "$u" >/dev/null 2>&1 || sudo useradd -m -s /bin/bash "$u"
  echo "${u}:$(openssl rand -base64 18)" | sudo chpasswd
done
```
Thêm block `Match` vào **cuối** `/etc/ssh/sshd_config` (không đặt phía trên các lệnh `Include`; kiểm tra ưu tiên nếu có `/etc/ssh/sshd_config.d/50-cloud-init.conf`):
```text
Match Address 127.0.0.1 User labuser1,labuser2,labuser3
    PasswordAuthentication yes
```
Kiểm tra cú pháp, tải lại `sshd` và **kiểm tra 2 chiều** bằng `sshd -T -C` (thay `<VM1_TAILSCALE_IP>` bằng IP Tailscale thực tế của VM1, ví dụ trong dải `100.64.0.0/10`):
```bash
sudo sshd -t && sudo systemctl reload ssh
sudo sshd -T -C user=labuser1,addr=127.0.0.1 | grep -i passwordauthentication
# Kỳ vọng: passwordauthentication yes
sudo sshd -T -C user=labuser1,addr=<VM1_TAILSCALE_IP> | grep -i passwordauthentication
# Kỳ vọng: passwordauthentication no
```
Thử 1 lần sai mật khẩu trên `127.0.0.1` để xác nhận `/var/log/auth.log` ghi `Failed password`:
```bash
ssh -4 -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null labuser1@127.0.0.1 exit || true
sudo tail -n 5 /var/log/auth.log
```

---

## Bước 2: Cài đặt Wazuh 4.9.x, Khóa Phiên Bản & Đo Đỉnh RAM (Mốc Tuần 2)

### 2.1. Cài đặt & khóa cứng gói `apt` tránh tự nâng cấp
```bash
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
sudo /var/ossec/bin/wazuh-control info
sudo apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard
```
* Ghi **chính xác phiên bản thực tế** từ `wazuh-control info` (ví dụ `4.9.2` hoặc bản `4.9.x` vừa cài) vào `configs/wazuh/version_manifest.json` (tạo từ `configs/wazuh/version_manifest.template.json`) và thống nhất với Khánh để đưa vào `manifest_*.json`.

### 2.2. Đo **đỉnh RAM (peak RAM)** Tuần 2 & phương án dự phòng Manager thuần
* **Lưu ý:** Không chỉ đo lúc máy nhàn rỗi — hãy đo `free -h` / `htop` **trong lúc Wazuh đang chạy FIM scan hoặc đang nạp log**:
  ```bash
  free -h
  df -h /
  sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard --no-pager
  ```
* Ghi lại `peak_ram_gib_week2`, `disk_used_gib_week2`, `rsyslog_enabled: true` vào `configs/wazuh/version_manifest.json`.
* **Phương án dự phòng nếu VM1 quá tải RAM (> 7.5 GiB):** Tắt Indexer, Dashboard **và `filebeat`** (tránh `filebeat` chiếm RAM và spam log lỗi kết nối tới Indexer), giữ lại `wazuh-manager` thuần — vẫn phân tích thật và ghi đầy đủ `/var/ossec/logs/alerts/alerts.json`:
  ```bash
  sudo systemctl disable --now wazuh-dashboard wazuh-indexer filebeat
  ```
* **Tạo tệp nạp Suricata `eve.json` chế độ Batch và cấp quyền sở hữu cho `$USER` (QUAN TRỌNG):**
  ```bash
  sudo mkdir -p /var/log/lab_ingest
  sudo touch /var/log/lab_ingest/suricata_eve.json
  sudo chown "$USER:$USER" /var/log/lab_ingest/suricata_eve.json
  chmod 644 /var/log/lab_ingest/suricata_eve.json
  ```
  > **Vì sao bắt buộc `chown "$USER:$USER"`?** Để khi nạp `eve.json` của Phú ở Bước 4.1 & 6.1 ta append **KHÔNG CẦN `sudo`**. Nếu dùng `sudo`, Wazuh sẽ bắn **Rule `5402` (*Successful sudo to ROOT*)** với giờ hiện tại chen trước các cảnh báo PCAP ngày cũ → làm `collector/reader.py` (`stop_at_window_end=True`) dừng sớm và bỏ sót toàn bộ các ca Mạng phía sau!

* Tạo môi trường Python 3.12 trên VM1 (từ thư mục repo):
  ```bash
  python3 -m venv .venv && source .venv/bin/activate
  pip install -r requirements.txt
  ```
* **Chụp Snapshot `02_services_installed`** (nhắn Phú thao tác trên KVM/Cockpit).

---

## Bước 3: Thiết lập Cấu hình **B0 (Baseline)** & Khóa Snapshot `03_b0_baseline_locked`

1. **Kiểm tra `<localfile>` sẵn có trước khi sửa `ossec.conf` (TRÁNH ĐỌC ĐÚP `auth.log`!):**
   ```bash
   sudo grep -n -A3 "<localfile>" /var/ossec/etc/ossec.conf
   ```
   * Xác nhận `/var/log/auth.log` và `/var/log/syslog` **đã có đúng 1 lần** trong `ossec.conf` (không thêm trùng!).
   * **Chỉ thêm duy nhất 1 block** `/var/log/lab_ingest/suricata_eve.json` từ `configs/wazuh/b0_suricata_localfile.xml`.

2. **Cấu hình FIM B0 công bằng phạm vi (`/opt/lab_fim`):**
   * Merge khối `<syscheck>` trong `configs/wazuh/b0_fim_syscheck.xml` vào `/var/ossec/etc/ossec.conf` (giám sát `/opt/lab_fim`, bật `<alert_new_files>yes</alert_new_files>`, giữ quét định kỳ mặc định — không `realtime="yes"`, không `report_changes="yes"`).

3. **Khởi tạo 5 tệp FIM baseline deterministic:**
   ```bash
   sudo .venv/bin/python -m scripts.generators.host.setup_fim_lab --reset \
     --baseline-out data/interim/host_runs/b0_fim_baseline.json
   sudo chown -R "$USER:$USER" data/interim/host_runs/
   ```

4. **Kiểm tra cú pháp Wazuh 4.9.x, khởi động lại & chờ FIM quét xong baseline:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo /var/ossec/bin/wazuh-logcollector -t
   sudo /var/ossec/bin/wazuh-syscheckd -t
   date -u +"Restart time UTC: %Y-%m-%d %H:%M:%S"
   sudo systemctl restart wazuh-manager
   sudo grep -i "File integrity monitoring scan ended" /var/ossec/logs/ossec.log | tail -n 3
   ```
   * **Kiểm tra bắt buộc:** Thời điểm trên dòng `File integrity monitoring scan ended` phải **mới hơn** thời điểm vừa `restart wazuh-manager` (tránh nhầm với dòng của lần quét cũ).

5. **Lưu bản sao full cấu hình B0, trả quyền sở hữu & dọn trống `alerts.json`:**
   ```bash
   sudo cp /var/ossec/etc/ossec.conf configs/wazuh/b0_ossec.conf
   sudo cp /var/ossec/etc/rules/local_rules.xml rules/b0_baseline/wazuh/local_rules.xml
   sudo chown "$USER:$USER" configs/wazuh/b0_ossec.conf rules/b0_baseline/wazuh/local_rules.xml
   chmod 644 configs/wazuh/b0_ossec.conf rules/b0_baseline/wazuh/local_rules.xml
   sha256sum configs/wazuh/b0_ossec.conf rules/b0_baseline/wazuh/local_rules.xml
   : > /var/log/lab_ingest/suricata_eve.json
   sudo truncate -s 0 /var/ossec/logs/alerts/alerts.json
   sudo stat -c '%s bytes' /var/ossec/logs/alerts/alerts.json
   ```
   * Điền mã băm SHA-256 vào `configs/wazuh/version_manifest.json`.
   * **Nhắn Phú chụp Snapshot `03_b0_baseline_locked` cho VM1.**

---

## Bước 3.5: Giai đoạn Dev — Chạy & Sao Lưu 8 ca Host `dev` (Trước Khi Revert Chạy Test!)

Để tập dữ liệu cuối cùng đủ **48 ca (`16 dev + 32 test`)** vượt qua `scripts/validate_manifest.py --strict-48`, thực hiện chạy 8 ca `dev` (`4 H1 dev + 4 H2 dev`) trên **B0** (ngay sau Snapshot `03_b0_baseline_locked`) và **bắt buộc sao lưu ra ngoài VM1 trước khi revert Snapshot**:
```bash
sudo .venv/bin/python -m scripts.generators.host.run_h1_fim \
  --profile b0 --split dev --overwrite-run-log --post-action-wait-sec 5.0 \
  --run-log data/interim/host_runs/b0_h1_dev_runs.jsonl

sudo .venv/bin/python -m scripts.generators.host.run_h2_ssh \
  --profile b0 --split dev --overwrite-run-log --reset-mode restart --post-action-wait-sec 5.0 \
  --run-log data/interim/host_runs/b0_h2_dev_runs.jsonl

sudo chown -R "$USER:$USER" data/raw/host/ data/interim/host_runs/

# QUAN TRỌNG: Sao lưu kết quả Dev ra VM3 hoặc máy cá nhân qua Tailscale TRƯỚC KHI revert Snapshot!
# (Nếu revert Snapshot mà chưa copy ra ngoài, toàn bộ file dev trên đĩa VM1 sẽ bị xóa trắng!)
rsync -avz data/raw/host/b0_* data/interim/host_runs/b0_*_dev_runs.jsonl <BACKUP_USER>@<VM3_OR_LAPTOP_TAILSCALE_IP>:~/host_dev_backup/b0/
```
* Sau khi xác nhận đã có bản sao lưu an toàn trên VM3/máy cá nhân, **revert VM1 về `03_b0_baseline_locked`** để chạy tập Test B0 ở Bước 4.

---

## Bước 4: Chạy Thực Nghiệm Chính Thức **B0** (Tập Test — 16 ca Mạng + 16 ca Host)

1. **Đồng bộ giờ, chốt mốc `RUN_START_UTC` (chống race-condition `5402`/`5502`/`502`) & nạp 16 ca Mạng KHÔNG DÙNG `sudo`:**
   ```bash
   # Sau khi revert Snapshot 03_b0_baseline_locked:
   sudo systemctl restart systemd-timesyncd && timedatectl status
   # Chờ 3s để phiên sudo ở trên đóng hẳn (nếu có 5402/5502 sẽ rơi TRƯỚC RUN_START_UTC):
   sleep 3
   RUN_START_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
   echo "B0 RUN_START_UTC=$RUN_START_UTC"
   ```
   * **Nạp tuần tự 16 tệp `eve.json` Mạng B0** theo thứ tự tăng dần `ingest_window.start` bằng user thường (**tuyệt đối không chạy lệnh `sudo` nào xen giữa**):
     ```bash
     cat data/runs/b0/N1-POS-03/eve.json >> /var/log/lab_ingest/suricata_eve.json
     # ... (lần lượt đủ 16 ca Test Mạng theo thứ tự tăng dần ingest_window.start)
     sleep 5
     ```

2. **Chạy 8 ca Test `H1` (FIM) cho B0:**
   ```bash
   sudo .venv/bin/python -m scripts.generators.host.run_h1_fim \
     --profile b0 --split test --overwrite-run-log --post-action-wait-sec 5.0 \
     --run-log data/interim/host_runs/b0_h1_test_runs.jsonl
   ```

3. **Chạy 8 ca Test `H2` (SSH Burst) cho B0 (Pre-case Reset tự động restart `wazuh-manager` trước từng ca):**
   ```bash
   sudo .venv/bin/python -m scripts.generators.host.run_h2_ssh \
     --profile b0 --split test --overwrite-run-log --reset-mode restart --post-action-wait-sec 5.0 \
     --run-log data/interim/host_runs/b0_h2_test_runs.jsonl
   ```
   *(Lưu ý: Trên B0 dùng `local_rules.xml` mặc định nên dòng syslog `lab_control` không tạo alert; Pre-case Reset bằng `systemctl restart wazuh-manager` vẫn xóa sạch 100% bộ đếm `5763`/`5720` giữa các ca. Trên B1, rule `100999` sẽ ghi dấu mốc vào `summary.control_marker_id` và được `--control-rule-id 100999` lọc khỏi `events.jsonl`.)*

4. **Xuất `b0_alerts.json` (lọc sạch bằng `--since "$RUN_START_UTC"`), khôi phục file `dev` & xuất `manifests/manifest_b0.json`:**
   ```bash
   # Kiểm tra nhanh đầu file alerts.json không chứa ký tự null \0:
   sudo head -c 4 /var/ossec/logs/alerts/alerts.json | od -c

   # Lọc --since "$RUN_START_UTC" loại bỏ 100% dòng 5402/5502/502 sót từ lúc chụp Snapshot/sync giờ:
   sudo .venv/bin/python -m scripts.generators.host.export_wazuh_alerts \
     --source /var/ossec/logs/alerts/alerts.json \
     --output data/raw/b0_alerts.json \
     --since "$RUN_START_UTC" \
     --summary-json data/interim/host_runs/b0_alerts_summary.json

   sudo chown -R "$USER:$USER" data/raw/ data/interim/host_runs/

   # Chép trả lại 8 ca Dev B0 đã sao lưu ở Bước 3.5 để ghép đủ 48 ca (--strict-48):
   rsync -avz <BACKUP_USER>@<VM3_OR_LAPTOP_TAILSCALE_IP>:~/host_dev_backup/b0/b0_*.log data/raw/host/
   rsync -avz <BACKUP_USER>@<VM3_OR_LAPTOP_TAILSCALE_IP>:~/host_dev_backup/b0/b0_*_dev_runs.jsonl data/interim/host_runs/

   .venv/bin/python -m scripts.generators.host.export_host_manifest \
     --run-log data/interim/host_runs/b0_h1_dev_runs.jsonl \
     --run-log data/interim/host_runs/b0_h2_dev_runs.jsonl \
     --run-log data/interim/host_runs/b0_h1_test_runs.jsonl \
     --run-log data/interim/host_runs/b0_h2_test_runs.jsonl \
     --merge-network-manifest manifests/manifest_network_b0.json \
     --output manifests/manifest_b0.json \
     --strict-48
   ```
   * Sao lưu `data/raw/b0_alerts.json`, `data/raw/host/b0_*.log` và `manifests/manifest_b0.json` sang VM3/máy cá nhân trước khi chuyển sang Bước 5.

---

## Bước 5: Thiết lập Cấu hình **B1 (Tuned)**, Khóa Snapshot `04_b1_tuned_locked` & Chạy 8 ca Dev B1

1. **Áp dụng tinh chỉnh 1 (`H1` FIM realtime):** Thay khối `<syscheck>` trong `/var/ossec/etc/ossec.conf` bằng `configs/wazuh/b1_fim_syscheck.xml` (`realtime="yes" report_changes="yes"` cho `/opt/lab_fim`).
2. **Áp dụng tinh chỉnh 2 & 3 (`rules/b1_tuned/wazuh/local_rules.xml`):**
   ```bash
   sudo cp rules/b1_tuned/wazuh/local_rules.xml /var/ossec/etc/rules/local_rules.xml
   ```
3. **Kiểm tra cú pháp & verify decoder thật trên VM1 bằng `wazuh-logtest`:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo /var/ossec/bin/wazuh-logcollector -t
   sudo /var/ossec/bin/wazuh-syscheckd -t
   ```
   Chạy `sudo /var/ossec/bin/wazuh-logtest` và dán 2 dòng mẫu để xác nhận:
   * Dòng 1: `Dec 22 11:00:00 vm1-wazuh sshd[1234]: Failed password for labuser2 from 127.0.0.1 port 54321 ssh2` → xác nhận khớp **`rule.id = 5760`** (cơ sở của rule `100202`).
   * Dòng 2: `Dec 22 11:00:00 vm1-wazuh lab_control: LAB_CORRELATION_CONTROL_MARKER seq=1 status=reset_ok` → xác nhận khớp **`rule.id = 100999`** (level `3`).
4. **Dọn trống `suricata_eve.json` (tồn dư từ B0), reset 5 file FIM baseline, khởi động lại Wazuh & chờ FIM baseline xong:**
   ```bash
   : > /var/log/lab_ingest/suricata_eve.json
   sudo .venv/bin/python -m scripts.generators.host.setup_fim_lab --reset \
     --baseline-out data/interim/host_runs/b1_fim_baseline.json
   sudo chown -R "$USER:$USER" data/interim/host_runs/
   date -u +"Restart time UTC: %Y-%m-%d %H:%M:%S"
   sudo systemctl restart wazuh-manager
   sudo grep -i "File integrity monitoring scan ended" /var/ossec/logs/ossec.log | tail -n 3
   ```
   * Xác nhận timestamp dòng `File integrity monitoring scan ended` **mới hơn** thời điểm vừa restart.
5. **Lưu bản sao full cấu hình B1, trả quyền sở hữu & dọn trống `alerts.json`:**
   ```bash
   sudo cp /var/ossec/etc/ossec.conf configs/wazuh/b1_ossec.conf
   sudo chown "$USER:$USER" configs/wazuh/b1_ossec.conf
   chmod 644 configs/wazuh/b1_ossec.conf
   sha256sum configs/wazuh/b1_ossec.conf rules/b1_tuned/wazuh/local_rules.xml
   sudo truncate -s 0 /var/ossec/logs/alerts/alerts.json
   sudo stat -c '%s bytes' /var/ossec/logs/alerts/alerts.json
   ```
   * Cập nhật mã băm SHA-256 vào `configs/wazuh/version_manifest.json`.
   * **Nhắn Phú chụp Snapshot `04_b1_tuned_locked` cho VM1.**
6. **Chạy & sao lưu 8 ca Host `dev` trên B1 (rồi revert về `04_b1_tuned_locked` để chạy 16 ca Test tinh khiết):**
   ```bash
   sudo .venv/bin/python -m scripts.generators.host.run_h1_fim \
     --profile b1 --split dev --overwrite-run-log --post-action-wait-sec 5.0 \
     --run-log data/interim/host_runs/b1_h1_dev_runs.jsonl

   sudo .venv/bin/python -m scripts.generators.host.run_h2_ssh \
     --profile b1 --split dev --overwrite-run-log --reset-mode restart --post-action-wait-sec 5.0 \
     --run-log data/interim/host_runs/b1_h2_dev_runs.jsonl

   sudo chown -R "$USER:$USER" data/raw/host/ data/interim/host_runs/
   rsync -avz data/raw/host/b1_* data/interim/host_runs/b1_*_dev_runs.jsonl <BACKUP_USER>@<VM3_OR_LAPTOP_TAILSCALE_IP>:~/host_dev_backup/b1/
   ```
   * Sau khi xác nhận sao lưu xong, **revert VM1 về `04_b1_tuned_locked`** trước khi sang Bước 6.

---

## Bước 6: Chạy Thực Nghiệm **B1** (Tập Test) & Chạy Pipeline Đối Chứng Với Khánh

1. **Đồng bộ giờ, chốt `RUN_START_UTC` & nạp 16 ca Mạng B1 KHÔNG DÙNG `sudo`:**
   ```bash
   sudo systemctl restart systemd-timesyncd && timedatectl status
   sleep 3
   RUN_START_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
   echo "B1 RUN_START_UTC=$RUN_START_UTC"
   # Nạp tuần tự 16 tệp eve.json Mạng B1 theo thứ tự tăng dần ingest_window.start (KHÔNG sudo!)
   # ...
   sleep 5
   ```
2. **Chạy 8 ca Test `H1` và 8 ca Test `H2` cho B1:**
   ```bash
   sudo .venv/bin/python -m scripts.generators.host.run_h1_fim \
     --profile b1 --split test --overwrite-run-log --post-action-wait-sec 5.0 \
     --run-log data/interim/host_runs/b1_h1_test_runs.jsonl

   sudo .venv/bin/python -m scripts.generators.host.run_h2_ssh \
     --profile b1 --split test --overwrite-run-log --reset-mode restart --post-action-wait-sec 5.0 \
     --run-log data/interim/host_runs/b1_h2_test_runs.jsonl
   ```
3. **Xuất `data/raw/b1_alerts.json` (lọc `--since "$RUN_START_UTC"`), khôi phục file `dev` B1 & xuất `manifests/manifest_b1.json`:**
   ```bash
   sudo .venv/bin/python -m scripts.generators.host.export_wazuh_alerts \
     --source /var/ossec/logs/alerts/alerts.json \
     --output data/raw/b1_alerts.json \
     --since "$RUN_START_UTC" \
     --summary-json data/interim/host_runs/b1_alerts_summary.json

   sudo chown -R "$USER:$USER" data/raw/ data/interim/host_runs/

   rsync -avz <BACKUP_USER>@<VM3_OR_LAPTOP_TAILSCALE_IP>:~/host_dev_backup/b1/b1_*.log data/raw/host/
   rsync -avz <BACKUP_USER>@<VM3_OR_LAPTOP_TAILSCALE_IP>:~/host_dev_backup/b1/b1_*_dev_runs.jsonl data/interim/host_runs/

   .venv/bin/python -m scripts.generators.host.export_host_manifest \
     --run-log data/interim/host_runs/b1_h1_dev_runs.jsonl \
     --run-log data/interim/host_runs/b1_h2_dev_runs.jsonl \
     --run-log data/interim/host_runs/b1_h1_test_runs.jsonl \
     --run-log data/interim/host_runs/b1_h2_test_runs.jsonl \
     --merge-network-manifest manifests/manifest_network_b1.json \
     --output manifests/manifest_b1.json \
     --strict-48
   ```
4. **Đẩy tự động `manifests/` và `data/` lên nhánh `dev` cho GitHub Actions của Khánh (tùy chọn `--dry-run` / `--no-push` kiểm duyệt trước):**
   ```bash
   # Bước A — Kiểm tra sạch (SHA-256, giới hạn dung lượng, quét secret/IP, xem danh sách file):
   .venv/bin/python -m scripts.generators.host.publish_results \
     --branch dev \
     --manifest manifests/manifest_b0.json \
     --manifest manifests/manifest_b1.json \
     --alerts data/raw/b0_alerts.json \
     --alerts data/raw/b1_alerts.json \
     --strict-48 \
     --dry-run

   # Bước B — Commit & Push lên nhánh `dev` (hoặc thêm `--no-push` để duyệt thủ công trước khi push):
   .venv/bin/python -m scripts.generators.host.publish_results \
     --branch dev \
     --manifest manifests/manifest_b0.json \
     --manifest manifests/manifest_b1.json \
     --alerts data/raw/b0_alerts.json \
     --alerts data/raw/b1_alerts.json \
     --strict-48
   ```

5. **Hoặc chạy thủ công đối chứng B0 vs B1 (64 lượt = 32 ca Test × 2 cấu hình) qua pipeline của Khánh:**
   *(Dùng 2 lệnh `run` + `--compare-with-run` để giữ nguyên `ingest_window` thực của từng đợt chạy Host).*
   ```bash
   .venv/bin/python -m scripts.run_pipeline run \
     --run-id b0-test-001 --profile B0 --mode batch \
     --manifest manifests/manifest_b0.json \
     --wazuh-alerts data/raw/b0_alerts.json \
     --suricata-eve-dir data/runs/b0 \
     --split test --control-rule-id 100999 --abort-on-evidence-error

   .venv/bin/python -m scripts.run_pipeline run \
     --run-id b1-test-001 --profile B1 --mode batch \
     --manifest manifests/manifest_b1.json \
     --wazuh-alerts data/raw/b1_alerts.json \
     --suricata-eve-dir data/runs/b1 \
     --split test --control-rule-id 100999 --compare-with-run b0-test-001 \
     --abort-on-evidence-error
   ```

---

## Checklist Nghiệm Thu Bàn Giao Của Thành Viên L
- [ ] Không có IP Tailscale thật hay mật khẩu cứng nào lọt vào mã nguồn/tài liệu trên GitHub.
- [ ] Đã kiểm tra 2 chiều `sshd -T -C` (`127.0.0.1` → `yes`, `<VM1_TAILSCALE_IP>` → `no`) và xác nhận `rsyslog` ghi vào `/var/log/auth.log` + `/var/log/syslog`.
- [ ] Đã khóa `apt-mark hold` các gói Wazuh, đo **peak RAM** lúc tải thật (tắt kèm `filebeat` nếu chuyển Manager-only) và ghi vào `configs/wazuh/version_manifest.json` (tổng hợp vào `configs/version_manifest.json`).
- [ ] Đã lưu **đầy đủ** `configs/wazuh/b0_ossec.conf`, `configs/wazuh/b1_ossec.conf`, `rules/b0_baseline/wazuh/local_rules.xml`, `rules/b1_tuned/wazuh/local_rules.xml` kèm SHA-256 và quyền đọc sạch cho `$USER`.
- [ ] Đã xác nhận `b0_ossec.conf` và `b1_ossec.conf` **không** trùng lặp `<localfile>` cho `/var/log/auth.log`; đã dọn trống `suricata_eve.json` giữa B0 và B1; nạp 16 ca Mạng Batch **không dùng `sudo`** và xuất `alerts.json` kèm `--since "$RUN_START_UTC"`.
- [ ] Đã kiểm tra `wazuh-logtest` xác nhận `Failed password` → `5760` và control marker → `100999` (level `3`).
- [ ] Đã sao lưu 8 ca `dev` (cả B0 & B1) ra ngoài VM1 trước khi revert Snapshot và ghép đủ **48 ca (`16 dev + 32 test`)** vượt qua `validate_manifest.py --strict-48 --check-files`, không rò rỉ nhãn.
- [ ] Ca âm `H2` (1–3 lần sai và ca biên `H2-NEG-06` 3+3 cách 65s) không bị tính nhầm thành burst (`FP = 0`).
- [ ] Snapshot `02_services_installed`, `03_b0_baseline_locked`, `04_b1_tuned_locked`, `05_final_defense_ready` sẵn sàng trên KVM/Cockpit.
