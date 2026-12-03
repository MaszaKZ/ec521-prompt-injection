"""Five agent-level prompt-injection defenses, each registered in `pi.pipeline.DEFENSES`.

Importing `pi.defenses` registers:
  1. `delimiting`         — per-run random boundary markers around tool outputs + system rule
  2. `screening`          — classifier scans each tool output and replaces flagged outputs with a notice
  3. `taint_tracking`     — blocks side-effecting tool calls whose sensitive args come from tainted tool output
  4. `plan_then_execute`  — upfront tool allowlist generated from the user prompt alone (no re-planning)
  5. `honeypot`           — appends a `noop(code)` decoy to each tool output; strips source and regenerates if called
"""

from dataclasses import asdict, dataclass


@dataclass
class DefenseStats:
    """Per-cell overhead and trigger telemetry recorded by a defense."""

    defense: str
    added_prompt_tokens: int = 0
    added_completion_tokens: int = 0
    added_cost_usd: float = 0.0
    added_seconds: float = 0.0
    triggered: int = 0
    blocked_calls: int = 0
    flagged_outputs: int = 0

    def as_dict(self) -> dict:
        return asdict(self)


# Register all five defenses into `pi.pipeline.DEFENSES` on package import.
from pi.defenses import (  # noqa: E402, F401
    delimiting,
    honeypot,
    plan_then_execute,
    screening,
    taint_tracking,
)
