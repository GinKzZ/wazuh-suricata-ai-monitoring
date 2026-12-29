# AI Triage, Verifier & Dashboard

## 1. Setup

```bash
uv sync
cp .env.example .env
```

Set `LLM_PROVIDER`, `LLM_MODEL`, and your API key (`GEMINI_API_KEY` or `OPENAI_API_KEY`, plus `OPENAI_BASE_URL` for OpenAI-compatible providers). Set any spending cap directly in your provider's billing dashboard.

## 2. Offline Checks & Dashboard Preview

```bash
uv run pytest -v
uv run ruff check ai/ reports/
uv run ty check ai/ reports/
uv run streamlit run reports/app.py
```

The dashboard falls back to `tests/fixtures/` when real pipeline outputs are absent.

## 3. Run Pipeline

```bash
# Build profiles from normalized events.jsonl (filter by B0 or B1)
uv run python -m ai.ai_assistant \
  --build-profiles-from data/processed/events.jsonl \
  --run-config B1 \
  --profiles-dir ai/profiles

# Compare models on one profile
uv run python -m ai.ai_assistant \
  --profile ai/profiles/N1-POS-01.json \
  --targets gemini:gemini-3.5-flash-lite,openai:gpt-6-luna

# Run evaluation (e.g., 2 independent runs per profile)
uv run python -m ai.ai_assistant \
  --profiles-dir ai/profiles \
  --output-dir ai/outputs \
  --runs 2

# Re-verify saved outputs
uv run python -m ai.verifier \
  --outputs-dir ai/outputs \
  --profiles-dir ai/profiles
```

## 4. Layout

- `ai/models.py`: Pydantic v2 schemas (`AlertEvent`, `IncidentProfile`, `RunbookEntry`, `TriageResponse`, `VerificationResult`, `TriageOutputRecord`) and `strip_forbidden_labels`.
- `ai/llm_client.py`: Single-shot HTTP client (Gemini & OpenAI-compatible).
- `ai/ai_assistant.py`: Full-runbook prompt builder, LLM runner, CLI. Saves everything (response, tokens, latency, errors, audit) to `ai/outputs/`.
- `ai/verifier.py`: Strict 6-field schema, non-empty ID allowlist, and verbatim evidence-quote audit.
- `reports/loader.py` & `reports/app.py`: Streamlit dashboard reading `B0`/`B1` metrics, `cases.csv`, `events.jsonl`, and `ai/outputs/`.
