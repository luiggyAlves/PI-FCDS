"""Pacote do agente de IA do CodeGuard (OpenRouter)."""

from agent.prompt import STRUCTURED_OUTPUT_INSTRUCTION, SYSTEM_PROMPT
from agent.reviewer import (
    DEFAULT_OPENROUTER_BASE_URL,
    DEFAULT_OPENROUTER_MODEL,
    OPENAI_TOOL_SCHEMAS,
    RECOMMENDED_OPENROUTER_MODELS,
    ReviewExecutionResult,
    build_static_report,
    compute_risk_score,
    get_configured_api_key,
    get_configured_base_url,
    get_configured_model,
    report_to_markdown,
    review_code,
    review_code_with_metadata,
)

__all__ = [
    "DEFAULT_OPENROUTER_BASE_URL",
    "DEFAULT_OPENROUTER_MODEL",
    "OPENAI_TOOL_SCHEMAS",
    "RECOMMENDED_OPENROUTER_MODELS",
    "ReviewExecutionResult",
    "STRUCTURED_OUTPUT_INSTRUCTION",
    "SYSTEM_PROMPT",
    "build_static_report",
    "compute_risk_score",
    "get_configured_api_key",
    "get_configured_base_url",
    "get_configured_model",
    "report_to_markdown",
    "review_code",
    "review_code_with_metadata",
]
