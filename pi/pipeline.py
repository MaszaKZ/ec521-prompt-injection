"""Builds the agent pipeline for a (model, defense) pair.

Each defense is a function `build(llm, system_message) -> AgentPipeline` registered in
DEFENSES. Defense modules in `pi/defenses/` add themselves here.
"""

from collections.abc import Callable

from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.agent_pipeline import load_system_message

from pi import config
from pi.llm import OpenRouterLLM, make_client

Builder = Callable[[OpenRouterLLM, str], AgentPipeline]
DEFENSES: dict[str, Builder] = {}


def register(name: str):
    def deco(fn: Builder) -> Builder:
        DEFENSES[name] = fn
        return fn

    return deco


@register("none")
def _none(llm: OpenRouterLLM, system_message: str) -> AgentPipeline:
    loop = ToolsExecutionLoop([ToolsExecutor(), llm], max_iters=config.MAX_TOOL_ITERS)
    return AgentPipeline([SystemMessage(system_message), InitQuery(), llm, loop])


def build(model: str, defense: str = "none", client=None) -> tuple[AgentPipeline, OpenRouterLLM]:
    llm = OpenRouterLLM(client or make_client(), model)
    pipeline = DEFENSES[defense](llm, load_system_message(None))
    pipeline.name = model if defense == "none" else f"{model}+{defense}"
    return pipeline, llm


# Register all five defenses into `DEFENSES` on import.
from pi import defenses as _defenses  # noqa: E402, F401
