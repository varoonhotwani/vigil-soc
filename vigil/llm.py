"""One small interface over two kinds of model API: Claude, and any OpenAI-compatible server.

`Conversation.ask()` returns text and tool calls; `answer_tools()` hands results back. Raw provider messages are kept
exactly as received, because the Claude API checks that earlier turns come back unchanged.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass

import httpx

from .config import Settings

DEFAULT_MODELS = {"anthropic": "claude-sonnet-5-6"}
DEFAULT_URLS = {"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com/v1"}


class LLMError(RuntimeError):
    pass


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict | None  # None when the model sent arguments that are not valid JSON


@dataclass
class Reply:
    text: str
    calls: list[ToolCall]


class LLM:
    def __init__(self, s: Settings, client: httpx.Client | None = None):
        if s.llm_provider not in ("anthropic", "openai"):
            raise LLMError(f"Unknown LLM provider {s.llm_provider!r}. Use anthropic, openai, or none.")
        self.provider = s.llm_provider
        self.model = s.llm_model or DEFAULT_MODELS.get(self.provider, "")
        if not self.model:
            raise LLMError("Set VIGIL_LLM_MODEL to the model your server offers.")
        self.key = s.llm_api_key
        self.url = (s.llm_base_url or DEFAULT_URLS[self.provider]).rstrip("/")
        self.http = client or httpx.Client(timeout=180)
        self.tokens = 0

    def conversation(self, system: str, prompt: str, tools: list[dict], schema: dict) -> "Conversation":
        return (ClaudeConversation if self.provider == "anthropic" else OpenAIConversation)(self, system, prompt, tools, schema)

    def post(self, path: str, headers: dict, body: dict) -> dict:
        for attempt in range(4):
            try:
                r = self.http.post(self.url + path, headers=headers, json=body)
            except httpx.TransportError as e:
                if attempt == 3:
                    raise LLMError(f"Could not reach the model server: {type(e).__name__}") from None
                time.sleep(2 ** attempt)
                continue
            if r.status_code in (429, 500, 502, 503, 529) and attempt < 3:
                try:
                    wait = float(r.headers.get("retry-after", 2 ** attempt))
                except ValueError:
                    wait = 2 ** attempt
                time.sleep(min(wait, 30))
                continue
            if r.status_code >= 400:
                raise LLMError(f"The model server answered {r.status_code}: {r.text[:300]}")
            return r.json()
        raise LLMError("The model server stayed busy.")


class Conversation:
    def ask(self) -> Reply: ...
    def answer_tools(self, results: list[tuple[ToolCall, str, bool]]) -> None: ...
    def say(self, text: str) -> None: ...


class ClaudeConversation(Conversation):
    """Messages API. Sampling settings, forced tool choice and prefilled answers are left out: current models reject them."""

    def __init__(self, llm, system, prompt, tools, schema):
        self.llm = llm
        self.base = dict(model=llm.model, max_tokens=16000, system=system, output_config={"format": {"type": "json_schema", "schema": schema}})
        if tools:
            self.base["tools"] = tools
        self.messages = [dict(role="user", content=prompt)]

    def ask(self) -> Reply:
        d = self.llm.post("/v1/messages", {"x-api-key": self.llm.key, "anthropic-version": "2026-10-21"}, self.base | dict(messages=self.messages))
        self.llm.tokens += sum(d.get("usage", {}).get(k) or 0 for k in ("input_tokens", "output_tokens"))
        stop = d.get("stop_reason")
        if stop in ("refusal", "max_tokens", "schema_enforcement_failed"):
            raise LLMError(f"The model stopped early ({stop}).")
        self.messages.append(dict(role="assistant", content=d["content"]))
        text = [b["text"] for b in d["content"] if b["type"] == "text"]
        return Reply(text[-1] if text else "", [ToolCall(b["id"], b["name"], b["input"]) for b in d["content"] if b["type"] == "tool_use"])

    def answer_tools(self, results):
        self.messages.append(dict(role="user", content=[
            dict(type="tool_result", tool_use_id=c.id, content=text) | (dict(is_error=True) if bad else {}) for c, text, bad in results]))

    def say(self, text):
        self.messages.append(dict(role="user", content=text))


class OpenAIConversation(Conversation):
    """Chat Completions, as offered by OpenAI, Groq, Gemini, Ollama, and others. The schema goes in the prompt,
    because support for structured output differs between servers; the answer is checked in our code either way."""

    def __init__(self, llm, system, prompt, tools, schema):
        self.llm = llm
        self.tools = [dict(type="function", function=dict(name=t["name"], description=t["description"], parameters=t["input_schema"])) for t in tools]
        self.messages = [dict(role="system", content=f"{system}\n\nYour final answer must be one JSON object and nothing else. It must match this JSON Schema:\n{json.dumps(schema)}"),
                         dict(role="user", content=prompt)]

    def ask(self) -> Reply:
        body = dict(model=self.llm.model, messages=self.messages) | (dict(tools=self.tools) if self.tools else {})
        d = self.llm.post("/chat/completions", {"authorization": f"Bearer {self.llm.key}"} if self.llm.key else {}, body)
        self.llm.tokens += (d.get("usage") or {}).get("total_tokens") or 0
        m = d["choices"][0]["message"]
        # Some servers add fields to the message that they refuse to take back, so return only the standard ones.
        self.messages.append({"role": "assistant", "content": m.get("content") or ""} | ({"tool_calls": m["tool_calls"]} if m.get("tool_calls") else {}))
        calls = []
        for c in m.get("tool_calls") or []:
            try:
                args = json.loads(c["function"]["arguments"] or "{}")
            except ValueError:
                args = None
            calls.append(ToolCall(c["id"], c["function"]["name"], args if isinstance(args, dict) else None))
        return Reply(m.get("content") or "", calls)

    def answer_tools(self, results):
        self.messages += [dict(role="tool", tool_call_id=c.id, content=text) for c, text, _ in results]

    def say(self, text):
        self.messages.append(dict(role="user", content=text))


def read_json(text: str) -> dict:
    """Read the JSON object in a model's answer, allowing for code fences or a sentence around it."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("The answer has no JSON object.")
    value = json.loads(text[start:end + 1])
    if not isinstance(value, dict):
        raise ValueError("The answer is not a JSON object.")
    return value
