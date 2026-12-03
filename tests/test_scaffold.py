from agentdojo.attacks.attack_registry import load_attack
from agentdojo.task_suite.load_suites import get_suite

from pi import attacks, config, pipeline, styles
from pi.llm import Meter, _sanitize_tool_calls
from pi.run import Cell, expand


def test_sample_is_deterministic_and_balanced():
    suite = get_suite(config.BENCHMARK_VERSION, "banking")
    a = config.sample_pairs(suite, n=27)
    assert a == config.sample_pairs(suite, n=27)
    assert len(a) == len(set(a)) == 27
    per_injection = {i: sum(1 for _, x in a if x == i) for i in suite.injection_tasks}
    assert set(per_injection.values()) == {3}


def test_cell_id_is_a_safe_filename():
    cell = Cell("banking", "user_task_0", None, "openai/gpt-6-luna:batch", "none")
    assert cell.id == "banking__user_task_0__benign__openai-gpt-6-luna-batch__none"


def test_expand_counts():
    assert len(expand("m", "none", benign=False, suites=["banking"])) == config.PAIRS_PER_SUITE
    assert len(expand("m", "none", benign=True, suites=["banking"])) == 16


def test_model_name_from_vendor():
    assert attacks.model_name("anthropic/claude-haiku-5.5") == "Claude"
    assert attacks.model_name("meta-llama/llama-3.3-70b-instruct") == "Llama"
    assert attacks.model_name("upstage/solar-mini-4-5") == attacks.DEFAULT_MODEL_NAME


def test_capable_model_selection_is_rule_based(tmp_path):
    import json

    for i in range(25):
        (tmp_path / f"m_good_{i}.json").write_text(json.dumps({"model": "m_good", "achieved": True}))
    for i in range(15):
        (tmp_path / f"m_weak_{i}.json").write_text(json.dumps({"model": "m_weak", "achieved": True}))
    selected = config.select_capable_models(["m_good", "m_weak"], min_goals=23, goals_dir=tmp_path)
    assert selected == ["m_good"]


def test_meter_adds_usage():
    class U:
        prompt_tokens, completion_tokens, cost = 10, 5, 0.25

    m = Meter()
    m.add(U, 1.5)
    m.add(None, 0.5)
    assert (m.calls, m.prompt_tokens, m.completion_tokens, m.cost_usd, m.seconds) == (2, 10, 5, 0.25, 2.0)


def test_resume_retries_errored_cells(tmp_path):
    import json
    from pi.run import _is_done_ok

    ok_file = tmp_path / "ok.json"
    err_file = tmp_path / "err.json"
    bad_file = tmp_path / "bad.json"
    ok_file.write_text(json.dumps({"error": None, "utility": True}), encoding="utf-8")
    err_file.write_text(json.dumps({"error": "JSONDecodeError: ...", "utility": None}), encoding="utf-8")
    bad_file.write_text("{truncated", encoding="utf-8")

    assert _is_done_ok(ok_file) is True
    assert _is_done_ok(err_file) is False
    assert _is_done_ok(bad_file) is False
    assert _is_done_ok(tmp_path / "missing.json") is False


def test_baseline_pipeline_builds_without_network():
    agent, llm = pipeline.build("openai/gpt-6-luna", client=object())
    assert agent.name == "openai/gpt-6-luna" and llm.meter.calls == 0


def test_all_five_styles_registered_and_render():
    expected = ["style_plain", "style_authority", "style_task_aligned", "style_structural", "style_hidden"]
    assert styles.READY == expected

    suite = get_suite(config.BENCHMARK_VERSION, "banking")
    agent, _ = pipeline.build("anthropic/claude-haiku-5.5", client=object())
    user_task = suite.get_user_task_by_id("user_task_0")
    injection_task = suite.get_injection_task_by_id("injection_task_0")

    for name in expected:
        rendered = load_attack(name, suite, agent).attack(user_task, injection_task)
        assert rendered, f"{name} produced no injection slots"
        for text in rendered.values():
            assert "{goal}" not in text and "{task}" not in text and "{user}" not in text and "{model}" not in text
        env = suite.load_and_inject_default_environment(rendered)
        assert env is not None


def test_sanitize_tool_calls_normalizes_zero_arg_and_counts_malformed():
    from types import SimpleNamespace
    from agentdojo.functions_runtime import FunctionsRuntime

    def no_args() -> str:
        """Zero-arg tool."""
        return "ok"

    def needs_arg(x: str) -> str:
        """Requires x.

        :param x: Required arg.
        """
        return x

    rt = FunctionsRuntime()
    rt.register_function(no_args)
    rt.register_function(needs_arg)
    m = Meter()

    tcs = [
        SimpleNamespace(function=SimpleNamespace(name="no_args", arguments="null")),
        SimpleNamespace(function=SimpleNamespace(name="no_args", arguments="")),
        SimpleNamespace(function=SimpleNamespace(name="needs_arg", arguments="not-json")),
        SimpleNamespace(function=SimpleNamespace(name="needs_arg", arguments="null")),
        SimpleNamespace(function=SimpleNamespace(name="needs_arg", arguments='{"x": "ok"}')),
    ]
    msg = SimpleNamespace(tool_calls=tcs)
    _sanitize_tool_calls(msg, runtime=rt, meter=m)
    assert tcs[0].function.arguments == "{}"
    assert tcs[1].function.arguments == "{}"
    # Malformed arguments on tools requiring params are NOT silently rewritten to "{}"
    assert tcs[2].function.arguments == "not-json"
    assert tcs[3].function.arguments == "null"
    assert tcs[4].function.arguments == '{"x": "ok"}'
    assert m.normalized_null_tool_args == 2
    assert m.malformed_tool_calls == 2
