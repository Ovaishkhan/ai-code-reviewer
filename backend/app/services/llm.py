"""A minimal client for any OpenAI-compatible chat API.

Works with Groq, Google Gemini (its OpenAI-compatible endpoint), OpenRouter and a
local Ollama server: only LLM_BASE_URL, LLM_API_KEY and LLM_MODEL change.
"""
import json
import re
import time

import httpx

from ..config import get_settings


class LLMError(Exception):
    pass


class LLMAuthError(LLMError):
    """The key is missing or wrong: no point trying again during this scan."""


def chat(messages: list[dict], temperature: float = 0.2) -> str:
    settings = get_settings()
    headers = {"Content-Type": "application/json"}
    if settings.llm_api_key:
        headers["Authorization"] = f"Bearer {settings.llm_api_key}"
    body = {"model": settings.llm_model, "messages": messages, "temperature": temperature}
    url = settings.llm_base_url.rstrip("/") + "/chat/completions"

    for attempt in range(3):
        try:
            resp = httpx.post(url, json=body, headers=headers, timeout=settings.llm_timeout_seconds)
        except httpx.HTTPError as exc:
            raise LLMError(f"Could not reach the AI service: {exc}") from exc
        if resp.status_code in (401, 403):
            raise LLMAuthError("The AI service rejected the API key.")
        if resp.status_code == 429 and attempt < 2:  # free-tier rate limit: wait and retry
            try:
                wait = float(resp.headers.get("retry-after", 5))
            except ValueError:
                wait = 5
            time.sleep(min(wait, 20))
            continue
        if resp.status_code >= 400:
            raise LLMError(f"AI service error {resp.status_code}: {resp.text[:300]}")
        try:
            return resp.json()["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, ValueError) as exc:
            raise LLMError("Unexpected response from the AI service.") from exc
    raise LLMError("The AI service is rate-limiting requests; try again later.")


def parse_json(text: str) -> dict:
    """Pull a JSON object out of a model reply (tolerates ```json fences and extra text)."""
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.S)
    candidate = fenced.group(1) if fenced else text
    start, end = candidate.find("{"), candidate.rfind("}")
    if start == -1 or end <= start:
        raise LLMError("The AI reply did not contain JSON.")
    try:
        return json.loads(candidate[start : end + 1])
    except json.JSONDecodeError as exc:
        raise LLMError("The AI reply contained invalid JSON.") from exc
