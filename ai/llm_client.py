"""HTTP client for single-shot Cloud LLM API calls (OpenAI-compatible and Gemini)."""

from __future__ import annotations

import os
from typing import Any

import httpx

from ai.models import LLMResult

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"


def resolve_base_url(provider: str) -> str:
    """Return the effective API endpoint base URL for caching and HTTP calls."""
    provider_norm = provider.strip().lower()
    if provider_norm == "openai":
        return (os.getenv("OPENAI_BASE_URL", "").strip() or DEFAULT_OPENAI_BASE_URL).rstrip("/")
    if provider_norm == "gemini":
        return "https://generativelanguage.googleapis.com/v1beta"
    raise ValueError(f"Unsupported LLM provider '{provider}'. Expected 'openai' or 'gemini'.")


def call_cloud_llm(
    user_prompt: str,
    provider: str,
    model: str,
    *,
    system_prompt: str = "",
    temperature: float = 0.1,
    http_client: httpx.Client | None = None,
) -> LLMResult:
    """Call OpenAI-compatible or Gemini API with separated system/user roles."""
    provider_norm = provider.strip().lower()
    base_url = resolve_base_url(provider_norm)
    own_client = http_client is None
    client = http_client or httpx.Client(timeout=60.0)

    try:
        if provider_norm == "openai":
            api_key = os.getenv("OPENAI_API_KEY", "").strip()
            if not api_key:
                raise RuntimeError("Missing OPENAI_API_KEY environment variable.")
            messages: list[dict[str, str]] = []
            if system_prompt.strip():
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": user_prompt})
            resp = client.post(
                f"{base_url}/chat/completions",
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json={
                    "model": model,
                    "temperature": temperature,
                    "response_format": {"type": "json_object"},
                    "messages": messages,
                },
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            choices: list[dict[str, Any]] = data.get("choices") or []
            if not choices:
                raise RuntimeError(f"OpenAI-compatible response returned no choices: {data}")
            text: Any = (choices[0].get("message") or {}).get("content")
            if not isinstance(text, str) or not text.strip():
                raise RuntimeError(f"OpenAI-compatible response returned empty content: {data}")
            usage: dict[str, Any] = data.get("usage") or {}
            return LLMResult(
                raw_text=text,
                prompt_tokens=int(usage.get("prompt_tokens", 0)),
                completion_tokens=int(usage.get("completion_tokens", 0)),
            )

        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError("Missing GEMINI_API_KEY environment variable.")
        body: dict[str, Any] = {
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": temperature,
                "responseMimeType": "application/json",
            },
        }
        if system_prompt.strip():
            body["systemInstruction"] = {"parts": [{"text": system_prompt}]}
        resp = client.post(
            f"{base_url}/models/{model}:generateContent",
            params={"key": api_key},
            headers={"Content-Type": "application/json"},
            json=body,
        )
        resp.raise_for_status()
        data = resp.json()
        candidates: list[dict[str, Any]] = data.get("candidates") or []
        parts: list[dict[str, Any]] = (
            ((candidates[0].get("content") or {}).get("parts") or []) if candidates else []
        )
        text = parts[0].get("text") if parts else None
        if not isinstance(text, str) or not text.strip():
            raise RuntimeError(f"Gemini response returned no text parts: {data}")
        meta: dict[str, Any] = data.get("usageMetadata") or {}
        return LLMResult(
            raw_text=text,
            prompt_tokens=int(meta.get("promptTokenCount", 0)),
            completion_tokens=int(meta.get("candidatesTokenCount", 0)),
        )
    finally:
        if own_client:
            client.close()
