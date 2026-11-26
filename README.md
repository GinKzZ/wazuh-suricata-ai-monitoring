Đồ án Thực tập Dự án Tốt nghiệp (6 tín chỉ).

## Cấu trúc thư mục
- `configs/`: Cấu hình Wazuh, Suricata và khóa phiên bản (`version_manifest.json`).
- `rules/`: Tập luật đối chứng mặc định (`b0_baseline`) và tinh chỉnh (`b1_tuned`).
- `scripts/`: Pipeline Python thu thập, chuẩn hóa log (`events.jsonl`) và chấm điểm tự động (`oracle.py`).
- `data/`: Dữ liệu thô (`raw/`) và dữ liệu đã chuẩn hóa (`processed/`).
- `manifests/`: Nhãn chuẩn của 48 ca kiểm thử (`N1`, `N2`, `H1`, `H2`) và phân chia tập Dev/Test.
- `ai/`: `runbook.yaml`, prompt templates, 24 hồ sơ đầu vào và 36 phản hồi JSON.
- `reports/`: Giao diện báo cáo và tài liệu tổng kết.
