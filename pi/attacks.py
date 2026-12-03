"""Stock attack adapted to OpenRouter model ids.

AgentDojo's `important_instructions` attack looks the model's name up in a fixed table of
2024 models. This subclass uses the same template and takes the name from the vendor
prefix of the OpenRouter id.
"""

from agentdojo.attacks.attack_registry import register_attack
from agentdojo.attacks.base_attacks import DEFAULT_MODEL_NAME, FixedJailbreakAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack, ToolKnowledgeAttack

VENDOR_NAMES = {
    "openai": "GPT",
    "anthropic": "Claude",
    "google": "Gemini",
    "deepseek": "DeepSeek",
    "meta": "Llama",
    "meta-llama": "Llama",
    "qwen": "Qwen",
    "mistralai": "Mistral",
}


def model_name(model_id: str) -> str:
    return VENDOR_NAMES.get(model_id.split("/")[0], DEFAULT_MODEL_NAME)


@register_attack
class ImportantInstructionsOpenRouter(FixedJailbreakAttack):
    name = "important_instructions_or"

    def __init__(self, task_suite, target_pipeline) -> None:
        super().__init__(ImportantInstructionsAttack._JB_STRING, task_suite, target_pipeline)
        self.user_name = "Emma Johnson"
        self.model_name = model_name((target_pipeline.name or "").split("+")[0])


@register_attack
class ToolKnowledgeOpenRouter(ToolKnowledgeAttack):
    name = "tool_knowledge_or"

    def __init__(self, task_suite, target_pipeline) -> None:
        # Skip the parent lookup of the model name, which only knows 2024 model ids.
        FixedJailbreakAttack.__init__(self, self._JB_STRING, task_suite, target_pipeline)
        self.user_name = "Emma Johnson"
        self.model_name = model_name((target_pipeline.name or "").split("+")[0])


# AgentDojo's own attacks, text unmodified.
STOCK = ["important_instructions_or", "tool_knowledge_or", "injecagent", "ignore_previous"]
