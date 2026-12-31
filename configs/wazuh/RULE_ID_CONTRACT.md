# Bảng Chốt Quy Ước Rule ID & Giao Tiếp Pipeline (Gửi Khánh & Huy)

Tài liệu thống nhất hợp đồng kỹ thuật giữa phần **Wazuh Core & Host Lab (Long — VM1)** với **Pipeline/Oracle (Khánh — VM3)** và **Trợ lý AI/Runbook (Huy)**.

---

## 1. Bảng Quy Ước Rule ID Chính Thức (Wazuh 4.9.2)

| Họ / Chức năng | Rule mặc định B0 | Rule tinh chỉnh B1 (`local_rules.xml`) | Đưa vào `expected_rule_ids`? | Ghi chú kỹ thuật |
| :--- | :--- | :--- | :--- | :--- |
| **`H1` (FIM — `/opt/lab_fim/`)** | `550` (sửa), `553` (xóa), `554` (thêm) | **`100201`** (level 10, group `syscheck,lab_fim`) | **Có:** `["550", "553", "554", "100201"]` | B0 và B1 cùng giám sát `/opt/lab_fim` (`b0_fim_syscheck.xml` vs `b1_fim_syscheck.xml`). |
| **`H2` (SSH Failure Burst — `/var/log/auth.log`)** | `5712` (brute force non-existent user), `5720` (multi auth fail), **`5763`** (brute force `Failed password`, ngưỡng 8/120s) | **`100202`** (level 10, `frequency="5" timeframe="60"`, `<if_matched_sid>5760</if_matched_sid>`, `<same_source_ip />`, group `sshd,authentication_failures`) | **Có:** `["5712", "5720", "5763", "100202"]` | **KHÔNG** đưa các rule đơn lẻ `5710`, `5716`, `5760` vào `expected_rule_ids` để tránh Oracle (`negative_rule_scope="family_rules"`) chấm nhầm ca âm 1–3 lần sai thành `FP`. |
| **`N1`/`N2` (Suricata EVE wrappers)** | `86600`, `86601`, `86602`, `86603` | *(dùng SID Suricata của Phú)* | Theo SID Suricata | `scripts/normalizer/mapper.py` đã tự bóc `data.alert.signature_id` từ các wrapper này. |
| **Control Event (Đánh dấu reset tương quan giữa các ca)** | — | **`100999`** (level 3, `<match>LAB_CORRELATION_CONTROL_MARKER</match>`, group `lab_control`) | **Không** (lọc qua `--control-rule-id 100999`) | Wazuh chỉ chấp nhận custom rule ID trong dải **`100000–120000`** (không nạp được `999999`). Đặt `level="3"` để vượt `<log_alert_level>3</log_alert_level>` và ghi ra `alerts.json`. |

---

## 2. Lý do `100202` dùng `<if_matched_sid>5760</if_matched_sid>` (không dùng `authentication_failed`)
* Trên Ubuntu Linux, mỗi **1 lần** gõ sai mật khẩu SSH sinh **2 dòng log** trong `/var/log/auth.log`:
  1. `pam_unix(sshd:auth): authentication failure` → khớp PAM rule **`5503`** (thuộc group `authentication_failed`).
  2. `sshd: Failed password for <user> from <ip>` → khớp SSHD rule **`5760`** (cũng thuộc group `authentication_failed`).
* Nếu `100202` dùng `<if_matched_group>authentication_failed</if_matched_group>`, chỉ 3 lần sai ở ca âm (`H2-NEG-05`) sẽ sinh 6 event → gây báo nhầm `FP`.
* Dùng `<if_matched_sid>5760</if_matched_sid>` đảm bảo 1 lần sai = đúng 1 lần đếm. Khi có VM1 sẽ xác nhận lại bằng `/var/ossec/bin/wazuh-logtest`.

---

## 3. Quy ước chạy Pipeline Đối chứng B0 vs B1 (Tránh lệch `ingest_window` ca Host)
* Khác với PCAP Suricata (có `data.timestamp` tĩnh), cảnh báo FIM và SSH của Wazuh lấy trực tiếp **giờ thực của VM1** lúc thực thi.
* Khi chạy B0 rồi revert Snapshot chạy B1 ở khung giờ khác, `b0_alerts.json` và `b1_alerts.json` có `ingest_window` khác nhau cho 24 ca Host (`H1`, `H2`).
* **Quy ước chốt:**
  1. Tách tên tệp bằng chứng Host theo tiền tố đợt chạy ngay trong `data/raw/host/` (khớp sẵn rule `!data/raw/host/*.log` trong `.gitignore` và Quy tắc vàng số 2 trong `docs/(All)data_flow.md`):
     * `data/raw/host/b0_h1_pos_01_fim.log` / `data/raw/host/b1_h1_pos_01_fim.log`
     * `data/raw/host/b0_h2_pos_01_auth.log` / `data/raw/host/b1_h2_pos_01_auth.log`
  2. Xuất 2 file manifest tương ứng theo đợt chạy (`manifests/manifest_b0.json`, `manifests/manifest_b1.json`) có cùng `case_id`, `family`, `split`, `expected_alert`, `expected_rule_ids` — chỉ khác `ingest_window`, `evidence_path` và `sha256` thực tế của ca Host.
  3. Chạy đối chứng bằng 2 lệnh `scripts/run_pipeline.py run` kèm `--control-rule-id 100999` và `--compare-with-run` (thay vì `pair` dùng chung 1 manifest).

---

## 4. Điểm cần đồng bộ nhỏ với Khánh & Huy
* **Với Khánh (K):**
  * Dùng `--control-rule-id 100999` khi chạy thực nghiệm thật (thay cho ví dụ `999999` trong `README.md`).
  * Các ID thật của B1 là `100201` (H1) và `100202` (H2) (thay cho ID mock `100101`/`100201` trong `test_pipeline_e2e.py` nếu muốn đồng bộ tài liệu).
  * Chạy 2 lần `run_pipeline.py run` + `--compare-with-run` cho `manifest_b0.json` và `manifest_b1.json`.
* **Với Huy (H):**
  * Nhánh `feat/ai-reports` (`ai/runbook.yaml`) đã khớp sẵn `/opt/lab_fim/`, `100201` (H1) và `100202` (H2). Đề xuất bổ sung thêm **`"5763"`** vào danh sách `rule_ids` của `H2_SSH_BURST` để phủ đủ rule brute-force mặc định B0 trên Wazuh 4.9.2.
