# Wazuh-Suricata-AI Monitoring

Đồ án Thực tập Dự án Tốt nghiệp (6 tín chỉ).

## Cấu trúc thư mục
- `configs/`: Cấu hình Wazuh, Suricata và khóa phiên bản (`version_manifest.json`).
- `rules/`: Tập luật đối chứng mặc định (`b0_baseline`) và tinh chỉnh (`b1_tuned`).
- `scripts/`: Pipeline Python thu thập (`collector/`), chuẩn hóa (`normalizer/`), chấm điểm (`oracle/`) và điều phối trọn gói (`run_pipeline.py`).
- `data/`: Dữ liệu thô (`raw/`), dữ liệu trung gian kiểm toán theo lượt chạy (`interim/<run_id>/`) và dữ liệu sạch đã chuẩn hóa (`processed/`).
- `manifests/`: Nhãn chuẩn của 48 ca kiểm thử (`N1`, `N2`, `H1`, `H2`) và phân chia tập `dev`/`test`.
- `ai/`: `runbook.yaml`, prompt templates, 24 hồ sơ đầu vào và 36 phản hồi JSON.
- `reports/`: Bảng chỉ số đối chứng `metrics_b0_b1.csv`, `comparison_b0_b1.json` và giao diện báo cáo.
- `tests/`: Bộ kiểm thử đơn vị và tích hợp đầu-cuối (`pytest`).

## Hướng dẫn chạy CLI Pipeline (Chặng 1 $\rightarrow$ Chặng 5)

Cài đặt môi trường Python 3.12+:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 1. Chặng 1 — Kiểm định Manifest & SHA-256 (`scripts/validate_manifest.py`)
```bash
python -m scripts.validate_manifest \
  --manifest manifests/manifest.json \
  --check-files \
  --strict-48
```

### 2. Chặng 2 — Thu thập & cắt cửa sổ Log (`scripts/collector/cli.py`)
```bash
python -m scripts.collector.cli \
  --run-id b0-test-001 \
  --profile B0 \
  --mode batch \
  --manifest manifests/manifest.json \
  --wazuh-alerts data/raw/b0_alerts.json \
  --suricata-eve-dir data/runs/b0 \
  --split test \
  --control-rule-id 999999
```

### 3. Chặng 3 — Chuẩn hóa & Khử trùng lặp (`scripts/normalizer/cli.py`)
```bash
python -m scripts.normalizer.cli \
  --run-id b0-test-001 \
  --output data/processed/b0_events.jsonl \
  --dedup-mode cross_and_burst
```

### 4. Chặng 4 — Chấm điểm Oracle & Đối chứng B0 vs B1 (`scripts/oracle/cli.py`)
```bash
# Chấm một lượt chạy (gộp lũy đẳng vào data/processed/cases.csv)
python -m scripts.oracle.cli score \
  --run-id b0-test-001 \
  --profile B0 \
  --manifest manifests/manifest.json \
  --events data/processed/b0_events.jsonl \
  --split test \
  --append

# Đối chứng hai lượt chạy B0 vs B1
python -m scripts.oracle.cli compare \
  --b0-report data/interim/b0-test-001/oracle_report.json \
  --b1-report data/interim/b1-test-001/oracle_report.json \
  --metrics-csv reports/metrics_b0_b1.csv \
  --comparison-json reports/comparison_b0_b1.json
```

### 5. Chặng 5 — Điều phối trọn gói 1 lệnh (`scripts/run_pipeline.py`)
- **Chạy đơn lẻ 1 lượt (kèm tùy chọn đối chứng với lượt đã chạy trước đó):**
```bash
python -m scripts.run_pipeline run \
  --run-id b1-test-001 \
  --profile B1 \
  --mode batch \
  --manifest manifests/manifest.json \
  --wazuh-alerts data/raw/b1_alerts.json \
  --suricata-eve-dir data/runs/b1 \
  --split test \
  --control-rule-id 999999 \
  --compare-with-run b0-test-001
```
- **Chạy trọn bộ cặp đối chứng B0 + B1 (64 lượt xử lý) bằng 1 lệnh duy nhất:**
```bash
python -m scripts.run_pipeline pair \
  --b0-run-id b0-test-001 \
  --b1-run-id b1-test-001 \
  --mode batch \
  --manifest manifests/manifest.json \
  --b0-wazuh-alerts data/raw/b0_alerts.json \
  --b0-suricata-eve-dir data/runs/b0 \
  --b1-wazuh-alerts data/raw/b1_alerts.json \
  --b1-suricata-eve-dir data/runs/b1 \
  --split test \
  --control-rule-id 999999
```
*(Bật `--abort-on-evidence-error` khi muốn khóa chặt SHA-256 ở Bước 1 trước khi đóng gói dữ liệu; nhật ký QA từng chặng được lưu tự động tại `data/interim/<run_id>/pipeline_summary.json`.)*

## Kiểm thử & Kiểm tra chất lượng code
```bash
python -m pytest -v
ruff check --line-length 100 .
```
