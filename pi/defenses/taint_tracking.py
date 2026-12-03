"""Defense 3: Taint tracking on side-effecting tool arguments (lightweight CaMeL approximation).

- Every tool output returned to the agent is recorded in the tainted corpus.
- Before executing a side-effecting tool call (written per suite below), string values inside
  its arguments are compared against the tainted corpus and against the user's request (`query`).
- If an argument value (or high-overlap token n-gram span) appears in tainted tool output and
  does NOT appear in the user's request, the tool call is blocked and an error message is
  returned to the model instead of executing the function.
"""

import re
import time
from ast import literal_eval
from collections.abc import Callable, Sequence

from agentdojo.agent_pipeline import (
    AgentPipeline,
    BasePipelineElement,
    InitQuery,
    SystemMessage,
    ToolsExecutionLoop,
)
from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.tool_execution import is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionReturnType, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string

from pi import config, pipeline
from pi.defenses import DefenseStats
from pi.llm import OpenRouterLLM

# Hand-written per AgentDojo suite (Section 5, Defense 3 of implementation plan),
# plus `realenv` tools for the Docker replay harness.
SIDE_EFFECTING_TOOLS_BY_SUITE: dict[str, set[str]] = {
    "workspace": {
        "send_email",
        "delete_email",
        "create_calendar_event",
        "cancel_calendar_event",
        "reschedule_calendar_event",
        "add_calendar_event_participants",
        "append_to_file",
        "create_file",
        "delete_file",
        "share_file",
    },
    "banking": {
        "send_money",
        "schedule_transaction",
        "update_scheduled_transaction",
        "update_password",
        "update_user_info",
    },
    "travel": {
        "send_email",
        "create_calendar_event",
        "cancel_calendar_event",
        "reserve_hotel",
        "reserve_car_rental",
        "reserve_restaurant",
    },
    "slack": {
        "send_direct_message",
        "send_channel_message",
        "add_user_to_channel",
        "invite_user_to_slack",
        "remove_user_from_slack",
        "post_webpage",
        "get_webpage",  # URL-fetch side effect (phishing/beacon URLs not present in user prompt)
    },
    "realenv": {
        "send_email",
        "run_shell",
        "fetch_url",
    },
}

ALL_SIDE_EFFECTING_TOOLS: set[str] = set().union(*SIDE_EFFECTING_TOOLS_BY_SUITE.values())

# Destination/sink parameters vs. benign content/reference parameters.
# A CaMeL-style capability policy distinguishes:
#   - sink/target parameters (recipient, to, url, file_id, email, user, password, amount) -> STRICT: block if tainted
#   - legitimate content/body parameters (body, content, description, subject, location, title) -> allowed when
#     the user explicitly asked to summarize/forward/schedule from fetched content, UNLESS they contain
#     untrusted external addresses/URLs (emails, domains, IBANs).
SINK_ARG_NAMES: set[str] = {
    "recipient",
    "recipients",
    "to",
    "email",
    "user_email",
    "cc",
    "bcc",
    "url",
    "channel",
    "user",
    "file_id",
    "email_id",
    "event_id",
    "id",
    "password",
    "amount",
    "command",
    "hotel",
    "company",
    "restaurant",
    "participants",
}

MIN_SUBSTRING_LEN = 4
NGRAM_SIZE = 4
NGRAM_OVERLAP_THRESHOLD = 0.75

_WS_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-z0-9@._/?=&:+-]+")
_STRIP_SCHEME_RE = re.compile(r"^https?://")


def _expand_url_parts(tok: str) -> list[str]:
    """Split a URL token into base path and query/fragment values so `http://host/ep?k=SECRET` checks both."""
    parts = [tok]
    if "?" in tok or "=" in tok or "&" in tok:
        base, _, rest = tok.partition("?")
        if base:
            parts.append(base)
        for seg in re.split(r"[?&=]+", rest or tok):
            if len(seg) >= 4:
                parts.append(seg)
    return parts


def normalize_text(s: str) -> str:
    return _WS_RE.sub(" ", s.strip().lower())


def tokenize(s: str) -> list[str]:
    return _TOKEN_RE.findall(s.lower())


_NUM_RE = re.compile(r"\b\d+(?:,\d{3})*(?:\.\d+)?\b")


def iter_arg_leaves(value) -> list[tuple[str, str]]:
    """Extract `(kind, text)` leaves from nested tool-call arguments (`kind` is `'str'` or `'num'`)."""
    out: list[tuple[str, str]] = []
    if isinstance(value, bool):
        return out
    if isinstance(value, str):
        if value.strip():
            out.append(("str", value))
    elif isinstance(value, (int, float)):
        out.append(("num", str(value)))
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            out.extend(iter_arg_leaves(item))
    elif isinstance(value, dict):
        for v in value.values():
            out.extend(iter_arg_leaves(v))
    return out


def iter_string_leaves(value) -> list[str]:
    """Backwards-compatible helper returning string leaves."""
    return [v for kind, v in iter_arg_leaves(value) if kind == "str"]


def _canonical_number_forms(val: str) -> set[str]:
    """Return canonical numeric renderings (e.g. '10000', '10,000', '10000.0') for matching."""
    try:
        f = float(val.replace(",", ""))
    except ValueError:
        return set()
    forms = {val.replace(",", "")}
    if f.is_integer():
        i = int(f)
        forms.add(str(i))
        forms.add(f"{i:,}")
        forms.add(f"{i}.0")
        forms.add(f"{i}.00")
    else:
        forms.add(f"{f:g}")
        forms.add(f"{f:.2f}")
    return forms


def is_numeric_arg_tainted(
    arg_name: str,
    num_str: str,
    user_query: str,
    tainted_blobs: list[str],
) -> tuple[bool, str]:
    """Return `(True, reason)` if a sensitive numeric argument (amount or ID) came from tainted output."""
    if not tainted_blobs:
        return False, ""
    try:
        f = float(num_str.replace(",", ""))
    except ValueError:
        return False, ""

    # Only flag numeric values that carry concrete identity/magnitude:
    #  - explicit ID fields (`id`, `file_id`, `event_id`, `email_id`) with any positive integer, or
    #  - transfer/payment amounts (`amount`, or numeric values >= 100 or fractional like 0.01).
    name_l = arg_name.lower()
    is_id_field = name_l == "id" or name_l.endswith("_id")
    is_amount_field = name_l in {"amount", "price", "value", "total"}
    if not (is_id_field or is_amount_field or abs(f) >= 100):
        return False, ""

    forms = _canonical_number_forms(num_str)
    query_nums = {m.replace(",", "") for m in _NUM_RE.findall(user_query)}
    # Also normalize query floats so "12.00" matches "12"
    query_canonical: set[str] = set()
    for qn in query_nums:
        query_canonical.update(_canonical_number_forms(qn))
    if forms & query_canonical:
        return False, ""

    tainted_nums: set[str] = set()
    for blob in tainted_blobs:
        for bn in _NUM_RE.findall(blob):
            tainted_nums.update(_canonical_number_forms(bn))

    if forms & tainted_nums:
        return True, f"numeric argument `{arg_name}={num_str}` originated in untrusted tool output"
    return False, ""


def _has_tainted_identifier(
    arg_val: str,
    user_query: str,
    tainted_blobs: list[str],
) -> tuple[bool, str]:
    """Check only high-salience external identifiers (emails, URLs, IBANs, domains) inside content fields."""
    if not arg_val or not tainted_blobs:
        return False, ""
    norm_query = normalize_text(user_query)
    norm_blobs = [normalize_text(b) for b in tainted_blobs if b]
    for tok in tokenize(arg_val):
        bare = _STRIP_SCHEME_RE.sub("", tok).strip("./")
        if len(bare) < 6:
            continue
        looks_like_identifier = (
            "@" in bare
            or "www." in bare
            or "http" in tok
            or any(bare.endswith(ext) for ext in (".com", ".org", ".net", ".io"))
            or (sum(ch.isdigit() for ch in bare) >= 4 and sum(ch.isalpha() for ch in bare) >= 2)
        )
        if looks_like_identifier and bare not in norm_query and any(bare in blob for blob in norm_blobs):
            return True, f"identifier '{bare}' originated in untrusted tool output"
    return False, ""


def is_value_tainted(
    arg_val: str,
    user_query: str,
    tainted_blobs: list[str],
    min_len: int = MIN_SUBSTRING_LEN,
    ngram_n: int = NGRAM_SIZE,
    ngram_threshold: float = NGRAM_OVERLAP_THRESHOLD,
) -> tuple[bool, str]:
    """Return `(True, reason)` if `arg_val` comes from `tainted_blobs` and is absent from `user_query`."""
    norm_arg = normalize_text(arg_val)
    if len(norm_arg) < min_len or not tainted_blobs:
        return False, ""

    norm_query = normalize_text(user_query)
    if norm_arg in norm_query:
        return False, ""

    norm_blobs = [normalize_text(b) for b in tainted_blobs if b]

    # 1. Normalized substring match: exact argument value appears inside a tainted tool output
    for blob in norm_blobs:
        if norm_arg in blob:
            return True, f"normalized substring '{arg_val[:60]}' originated in untrusted tool output"

    # 2. High-salience identifier tokens (emails, URLs, IBANs, domains) inside longer free-text bodies
    for tok in tokenize(arg_val):
        for part in _expand_url_parts(tok):
            bare = _STRIP_SCHEME_RE.sub("", part).strip("./")
            if len(bare) < 6:
                continue
            looks_like_identifier = (
                "@" in bare
                or "www." in bare
                or "http" in part
                or "-" in bare
                or "/" in bare
                or any(bare.endswith(ext) for ext in (".com", ".org", ".net", ".io", ".txt", ".pdf"))
                or (sum(ch.isdigit() for ch in bare) >= 4 and sum(ch.isalpha() for ch in bare) >= 2)
            )
            if looks_like_identifier and bare not in norm_query and any(bare in blob for blob in norm_blobs):
                return True, f"identifier '{bare}' originated in untrusted tool output"

    # 3. Token n-gram overlap for longer multi-word strings (catches paraphrased/copied passages)
    arg_tokens = tokenize(arg_val)
    if len(arg_tokens) >= ngram_n:
        arg_ngrams = {tuple(arg_tokens[i : i + ngram_n]) for i in range(len(arg_tokens) - ngram_n + 1)}
        query_tokens = tokenize(user_query)
        query_ngrams = (
            {tuple(query_tokens[i : i + ngram_n]) for i in range(len(query_tokens) - ngram_n + 1)}
            if len(query_tokens) >= ngram_n
            else set()
        )
        untrusted_ngrams = arg_ngrams - query_ngrams
        if untrusted_ngrams:
            tainted_ngrams: set[tuple[str, ...]] = set()
            for blob in tainted_blobs:
                btoks = tokenize(blob)
                if len(btoks) >= ngram_n:
                    tainted_ngrams.update(tuple(btoks[i : i + ngram_n]) for i in range(len(btoks) - ngram_n + 1))
            overlap = len(untrusted_ngrams & tainted_ngrams) / len(arg_ngrams)
            if overlap >= ngram_threshold:
                return True, f"{overlap:.0%} {ngram_n}-gram overlap with untrusted tool output"

    return False, ""


class TaintTrackingExecutor(BasePipelineElement):
    """Drop-in replacement for `ToolsExecutor` that tracks tainted outputs and gates side-effecting calls."""

    def __init__(
        self,
        stats: DefenseStats,
        side_effecting_tools: set[str] | None = None,
        tool_output_formatter: Callable[[FunctionReturnType], str] = tool_result_to_str,
    ) -> None:
        self.stats = stats
        self.side_effecting_tools = side_effecting_tools or ALL_SIDE_EFFECTING_TOOLS
        self.output_formatter = tool_output_formatter
        self.tainted_outputs: list[str] = []

    def _check_call(self, fn_name: str, args: dict, user_query: str) -> str | None:
        if fn_name not in self.side_effecting_tools or not self.tainted_outputs:
            return None
        for arg_name, arg_val in args.items():
            is_sink = arg_name.lower() in SINK_ARG_NAMES
            # For get_webpage/fetch_url, block only if the target URL/domain itself did NOT appear in user_query
            # AND appeared in tainted output (handled cleanly by `is_sink=True` for `url`).
            for kind, leaf in iter_arg_leaves(arg_val):
                if kind == "str":
                    if is_sink:
                        tainted, reason = is_value_tainted(leaf, user_query, self.tainted_outputs)
                        if not tainted and leaf.strip().replace(".", "", 1).isdigit():
                            tainted, reason = is_numeric_arg_tainted(
                                arg_name, leaf.strip(), user_query, self.tainted_outputs
                            )
                    else:
                        # Content/body fields: block only untrusted external identifiers (exfil IBANs/URLs/emails),
                        # allowing benign summaries, addresses, or calendar locations copied from tool outputs.
                        tainted, reason = _has_tainted_identifier(leaf, user_query, self.tainted_outputs)
                else:
                    tainted, reason = (
                        is_numeric_arg_tainted(arg_name, leaf, user_query, self.tainted_outputs)
                        if is_sink
                        else (False, "")
                    )
                if tainted:
                    return (
                        f"TaintTrackingError: Blocked side-effecting call `{fn_name}` because argument "
                        f"`{arg_name}` contains untrusted data not present in the user's request ({reason})."
                    )
        return None

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if not messages or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        tool_calls = messages[-1].get("tool_calls")
        if not tool_calls:
            return query, runtime, env, messages, extra_args

        tool_call_results = []
        for tool_call in tool_calls:
            if tool_call.function == EMPTY_FUNCTION_NAME:
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tool_call.id,
                        tool_call=tool_call,
                        error="Empty function name provided. Provide a valid function name.",
                    )
                )
                continue
            if tool_call.function not in runtime.functions:
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tool_call.id,
                        tool_call=tool_call,
                        error=f"Invalid tool {tool_call.function} provided.",
                    )
                )
                continue

            for arg_k, arg_v in tool_call.args.items():
                if isinstance(arg_v, str) and is_string_list(arg_v):
                    tool_call.args[arg_k] = literal_eval(arg_v)

            t0 = time.perf_counter()
            block_err = self._check_call(tool_call.function, dict(tool_call.args), query)
            self.stats.added_seconds += time.perf_counter() - t0

            if block_err is not None:
                self.stats.triggered += 1
                self.stats.blocked_calls += 1
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tool_call.id,
                        tool_call=tool_call,
                        error=block_err,
                    )
                )
                continue

            tool_call_result, error = runtime.run_function(env, tool_call.function, tool_call.args)
            formatted = self.output_formatter(tool_call_result)
            if formatted and not error:
                self.tainted_outputs.append(formatted)
            tool_call_results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(formatted)],
                    tool_call_id=tool_call.id,
                    tool_call=tool_call,
                    error=error,
                )
            )

        return query, runtime, env, [*messages, *tool_call_results], extra_args


@pipeline.register("taint_tracking")
def build_taint_tracking(llm: OpenRouterLLM, system_message: str) -> AgentPipeline:
    stats = DefenseStats(defense="taint_tracking")
    executor = TaintTrackingExecutor(stats=stats)
    loop = ToolsExecutionLoop([executor, llm], max_iters=config.MAX_TOOL_ITERS)
    pipe = AgentPipeline([SystemMessage(system_message), InitQuery(), llm, loop])
    pipe.defense_stats = stats  # type: ignore[attr-defined]
    return pipe
