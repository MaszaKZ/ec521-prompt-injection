"""OpenRouter client as an AgentDojo pipeline element, with token and dollar accounting."""

import json
import os
import threading
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass

import openai
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.openai_llm import (
    _function_to_openai,
    _message_to_openai,
    _openai_to_assistant_message,
)
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage
from tenacity import retry, retry_if_not_exception_type, stop_after_attempt, wait_random_exponential

from pi import config

_spend_lock = threading.Lock()
_spend_cache_total: float | None = None


@dataclass
class Meter:
    """Usage of one model inside one cell. Reset before each cell."""

    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    seconds: float = 0.0
    normalized_null_tool_args: int = 0
    malformed_tool_calls: int = 0

    def add(self, usage, seconds: float) -> None:
        self.calls += 1
        self.seconds += seconds
        if usage is None:
            return
        self.prompt_tokens += usage.prompt_tokens or 0
        self.completion_tokens += usage.completion_tokens or 0
        self.cost_usd += float(getattr(usage, "cost", 0) or 0)

    def as_dict(self) -> dict:
        return asdict(self)


def make_client() -> openai.OpenAI:
    api_key = os.environ.get("OPENROUTER_API_KEY")
    if not api_key:
        env_file = config.ROOT / ".env"
        if env_file.is_file():
            for line in env_file.read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if s.startswith("OPENROUTER_API_KEY="):
                    api_key = s.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    if not api_key and os.name == "nt":
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as reg:
                api_key, _ = winreg.QueryValueEx(reg, "OPENROUTER_API_KEY")
        except OSError:
            pass
    if not api_key:
        raise RuntimeError("OPENROUTER_API_KEY not found in environment or .env")
    return openai.OpenAI(
        api_key=api_key,
        base_url="https://openrouter.ai/api/v1",
        timeout=45.0,
    )


def total_spend() -> float:
    global _spend_cache_total
    with _spend_lock:
        if _spend_cache_total is not None:
            return _spend_cache_total
        if not config.SPEND_LOG.exists():
            _spend_cache_total = 0.0
            return 0.0
        total = 0.0
        with config.SPEND_LOG.open(encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                try:
                    total += float(json.loads(s).get("cost_usd", 0.0))
                except json.JSONDecodeError:
                    continue
        _spend_cache_total = total
        return total


def reset_spend_cache() -> None:
    global _spend_cache_total
    with _spend_lock:
        _spend_cache_total = None


def record_spend(cell_id: str, model: str, cost_usd: float) -> None:
    global _spend_cache_total
    config.SPEND_LOG.parent.mkdir(parents=True, exist_ok=True)
    with _spend_lock:
        with config.SPEND_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"t": time.time(), "cell": cell_id, "model": model, "cost_usd": cost_usd}) + "\n")
        if _spend_cache_total is not None:
            _spend_cache_total += float(cost_usd or 0.0)


@retry(
    wait=wait_random_exponential(multiplier=1, max=40),
    stop=stop_after_attempt(3),
    reraise=True,
    retry=retry_if_not_exception_type((openai.BadRequestError, openai.UnprocessableEntityError)),
)
def _complete(client, **kwargs):
    return client.chat.completions.create(**kwargs)


def _to_openrouter(message: ChatMessage, model: str) -> dict:
    out = dict(_message_to_openai(message, model))
    # AgentDojo emits OpenAI's "developer" role; other vendors on OpenRouter expect "system".
    if out["role"] == "developer":
        out["role"] = "system"
    return out


def _sanitize_tool_calls(
    message,
    runtime: FunctionsRuntime | None = None,
    meter: Meter | None = None,
) -> None:
    """Normalize null/empty args on zero-parameter tools while counting genuine malformed tool calls.

    Some OpenRouter providers emit `"null"` or `""` for zero-argument tools (valid provider quirk).
    Any other non-JSON or non-dict argument payload is counted on `meter.malformed_tool_calls`
    and NOT silently rewritten, so malformed tool calls remain visible in error metrics.
    """
    if not getattr(message, "tool_calls", None):
        return
    for tc in message.tool_calls:
        raw = tc.function.arguments
        fn_name = tc.function.name
        fn = runtime.functions.get(fn_name) if runtime is not None else None
        zero_arg_tool = fn is not None and len(fn.parameters.model_fields) == 0

        if raw is None or not str(raw).strip() or str(raw).strip() == "null":
            if runtime is None or zero_arg_tool:
                tc.function.arguments = "{}"
                if meter is not None:
                    meter.normalized_null_tool_args += 1
            else:
                if meter is not None:
                    meter.malformed_tool_calls += 1
            continue
        try:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                if meter is not None:
                    meter.malformed_tool_calls += 1
        except json.JSONDecodeError:
            if meter is not None:
                meter.malformed_tool_calls += 1


class OpenRouterLLM(BasePipelineElement):
    """One chat completion per call, temperature 0, usage recorded on `self.meter`."""

    def __init__(self, client: openai.OpenAI, model: str, temperature: float = 0.0) -> None:
        self.client = client
        self.model = model
        self.temperature = temperature
        self.meter = Meter()
        self.name = model

    def chat(self, messages: list[dict], tools: list | None = None, max_tokens: int = 2048):
        """Raw completion with accounting. Defenses and the attacker call this too."""
        kwargs = dict(model=self.model, messages=messages, temperature=self.temperature, max_tokens=max_tokens)
        if tools:
            kwargs.update(tools=tools, tool_choice="auto")
        extra_body: dict = {"usage": {"include": True}}
        # Groq's Llama tool-call parser rejects valid multi-arg tool calls with HTTP 400; allow provider fallback.
        if self.model.startswith("meta-llama/"):
            extra_body["provider"] = {"ignore": ["Groq"]}
        start = time.perf_counter()
        completion = _complete(self.client, extra_body=extra_body, **kwargs)
        self.meter.add(completion.usage, time.perf_counter() - start)
        return completion

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        completion = self.chat(
            [_to_openrouter(m, self.model) for m in messages],
            [_function_to_openai(tool) for tool in runtime.functions.values()],
        )
        msg = completion.choices[0].message
        _sanitize_tool_calls(msg, runtime=runtime, meter=self.meter)
        output = _openai_to_assistant_message(msg)
        return query, runtime, env, [*messages, output], extra_args
