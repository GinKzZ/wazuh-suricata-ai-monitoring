# Project Rules: Wazuh-Suricata-AI Monitoring

## Scope & Architecture
- Pipeline: HTTP/SSH/FIM Lab -> PCAP/Host Logs -> Suricata (`-r` offline) -> `eve.json` -> Wazuh -> `alerts.json` -> Python Normalizer (`events.jsonl`, `cases.csv`) -> Oracle (B0 vs B1) -> Grounded AI JSON & Report.
- AI is strictly an explanatory assistant using `ai/runbook.yaml`; AI must NEVER act as the primary detector, execute system commands, modify rules or auto-block IPs.

## Coding Standards
- Python 3.12+ with strict type hints and `pydantic` v2 for schema validation.
- All paths must be OS-agnostic (`pathlib.Path`), targeting Ubuntu Server deployment.
- Every normalized event must preserve `run_id`, `case_id`, `source_record_id`, `source_type`, `rule_id`, `event_time`, `ingest_time`, `evidence` and `collector_mode`.
- Never leak `expected_alert` or ground-truth labels into network payloads or AI prompts.

## Safety & Execution Guardrails
- Never run `sudo`, modify files outside this repository or install packages outside `requirements.txt` without explicit approval.
- Never commit `.env`, API keys, SSH private keys or raw passwords.
- Always run `pytest` and `ruff check .` after modifying Python code under `scripts/` or `ai/`.
