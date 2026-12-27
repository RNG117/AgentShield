"""Small OpenAI-compatible chat-completions client with safe fallback behavior."""
from __future__ import annotations
import json, os, time
from typing import Any
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

class LLMError(RuntimeError):
    pass

class LLMClient:
    def __init__(self, api_key: str | None = None, model: str | None = None,
                 base_url: str | None = None, timeout: int = 25, retries: int = 2):
        raw_key = api_key if api_key is not None else os.getenv("OPENAI_API_KEY", "")
        raw_model = model if model is not None else os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        raw_url = base_url if base_url is not None else os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
        self.api_key = raw_key.strip()
        self.model = raw_model.strip() or "gpt-4o-mini"
        self.base_url = raw_url.strip().rstrip("/")
        self.timeout, self.retries = timeout, max(0, retries)

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        if not self.available:
            raise LLMError("LLM API key is not configured.")
        payload: dict[str, Any] = {"model": self.model, "messages": messages, "temperature": 0.2}
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        body = json.dumps(payload).encode("utf-8")
        req = Request(self.base_url + "/chat/completions", data=body,
                      headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
                      method="POST")
        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                with urlopen(req, timeout=self.timeout) as response:
                    data = json.loads(response.read().decode("utf-8"))
                if not isinstance(data, dict) or not isinstance(data.get("choices"), list) or not data["choices"]:
                    raise LLMError("LLM API returned an invalid response structure.")
                message = data["choices"][0].get("message")
                if not isinstance(message, dict):
                    raise LLMError("LLM API returned an invalid message payload.")
                return message
            except HTTPError as exc:
                last_error = exc
                if exc.code not in (429, 500, 502, 503, 504) or attempt >= self.retries:
                    raise LLMError(f"LLM API returned HTTP {exc.code}.") from exc
            except (URLError, TimeoutError, KeyError, IndexError, TypeError, ValueError, OSError) as exc:
                last_error = exc
                if attempt >= self.retries:
                    raise LLMError(f"LLM request failed: {type(exc).__name__}.") from exc
            time.sleep(min(2 ** attempt, 4))
        raise LLMError(f"LLM request failed: {type(last_error).__name__ if last_error else 'unknown'}.")

    def guardian_callable(self, request: dict[str, str]) -> dict[str, Any]:
        """Adapter matching agent.guardian.analyze_context's documented contract."""
        message = self.chat([
            {"role":"system","content":request["system_prompt"]},
            {"role":"user","content":request["user_prompt"]},
        ])
        content = message.get("content")
        if not isinstance(content, str):
            raise LLMError("Guardian response did not contain text.")
        cleaned = content.strip()
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines and lines[0].strip().startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()
        try:
            parsed = json.loads(cleaned)
        except ValueError as exc:
            raise LLMError("Guardian response was not valid JSON.") from exc
        if not isinstance(parsed, dict):
            raise LLMError("Guardian response JSON must be an object.")
        return parsed
