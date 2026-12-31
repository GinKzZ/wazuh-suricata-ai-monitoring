# Wazuh B0 Baseline Rules Reference (VM1)

Thư mục này lưu bản sao tập luật mặc định **B0** (`local_rules.xml` gốc) từ VM1 trước khi chụp Snapshot `03_b0_baseline_locked`. Bản sao `ossec.conf` đầy đủ của cả B0 và B1 được đặt thống nhất tại `configs/wazuh/` (`b0_ossec.conf` và `b1_ossec.conf`).

## 1. Các rule mặc định của Wazuh 4.9.2 tham gia đánh giá B0
* **Họ `H1` (FIM — `0015-ossec_rules.xml`):**
  * `550`: Integrity checksum changed (tệp bị sửa nội dung/quyền).
  * `553`: File deleted (tệp bị xóa).
  * `554`: File added to the system (tệp mới được tạo; cần `<alert_new_files>yes</alert_new_files>` trong `configs/wazuh/b0_fim_syscheck.xml`).
* **Họ `H2` (SSH Failure Burst — `0095-sshd_rules.xml`):**
  * `5712`: `sshd: brute force trying to get access to the system. Non existent user.` (tương quan mặc định).
  * `5720`: `sshd: Multiple authentication failures.` (tương quan mặc định từ `5716`, ngưỡng 8 lần / 360s).
  * `5763`: `sshd: brute force trying to get access to the system.` (tương quan mặc định từ `5760`, ngưỡng 8 lần / 120s).
  * *Lưu ý:* Các rule đơn lẻ `5710`, `5716`, `5760` (1 lần sai mật khẩu) **không** được đưa vào `expected_rule_ids` của `H2` để tránh ca âm (gõ sai 1–3 lần) bị chấm nhầm thành `FP`.
* **Họ `N1`, `N2` (Suricata EVE wrappers — `0475-suricata_rules.xml`):**
  * `86600`–`86603`: Nhóm wrapper mặc định của Wazuh khi đọc `eve.json`. Normalizer của Khánh (`scripts/normalizer/mapper.py`) tự động bóc `data.alert.signature_id` của Suricata từ các wrapper này.

## 2. Lệnh sao lưu tệp B0 từ VM1 khi máy chủ sẵn sàng
```bash
# Chạy trên VM1 trước khi khóa Snapshot 03_b0_baseline_locked
sudo cp /var/ossec/etc/ossec.conf configs/wazuh/b0_ossec.conf
sudo cp /var/ossec/etc/rules/local_rules.xml rules/b0_baseline/wazuh/local_rules.xml
sha256sum configs/wazuh/b0_ossec.conf rules/b0_baseline/wazuh/local_rules.xml
```
Sau khi có mã băm SHA-256, điền vào `configs/wazuh/version_manifest.json` (tạo từ `configs/wazuh/version_manifest.template.json`) để tổng hợp vào `configs/version_manifest.json` chung của cả nhóm.
