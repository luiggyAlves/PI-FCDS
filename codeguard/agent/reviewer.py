"""Orquestrador do agente CodeGuard via OpenRouter (Tool Calling + Structured Outputs + Fallback)."""

from __future__ import annotations

import copy
import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv
from openai import OpenAI

from agent.prompt import STRUCTURED_OUTPUT_INSTRUCTION, SYSTEM_PROMPT
from engine.scanner import (
    detect_language,
    normalize_language,
    run_all_scans,
    scan_auth_and_routes,
    scan_network_exposure,
    scan_secrets,
    scan_web_and_input,
)
from engine.schemas import Finding, ReviewReport, RiskScoreLevel, StaticAlert

logger = logging.getLogger(__name__)

# Carrega variáveis do arquivo .env na raiz de codeguard/ (se existir)
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(_PROJECT_ROOT / ".env")

DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OPENROUTER_MODEL = "z-ai/glm-5"

RECOMMENDED_OPENROUTER_MODELS: tuple[str, ...] = (
    "z-ai/glm-5",
    "z-ai/glm-5.4",
    "z-ai/glm-5.3-flash",
    "z-ai/glm-5-turbo",
)

SCAN_TOOLS: list[Callable[..., list[dict[str, Any]]]] = [
    scan_secrets,
    scan_web_and_input,
    scan_auth_and_routes,
    scan_network_exposure,
]

TOOL_REGISTRY: dict[str, Callable[..., list[dict[str, Any]]]] = {
    fn.__name__: fn for fn in SCAN_TOOLS
}

OPENAI_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "scan_secrets",
            "description": (
                "Varre o código em busca de segredos hardcoded, chaves de API, "
                "chaves privadas e senhas em texto puro."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "language": {
                        "type": "string",
                        "description": "Linguagem do código (ex.: 'python', 'javascript', 'env') ou 'auto'.",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "scan_web_and_input",
            "description": (
                "Varre o código em busca de SQL Injection, XSS, execução insegura "
                "(eval/exec/shell=True) e validação insuficiente de entrada."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "language": {
                        "type": "string",
                        "description": "Linguagem do código (ex.: 'python', 'javascript', 'html') ou 'auto'.",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "scan_auth_and_routes",
            "description": (
                "Varre o código em busca de rotas sensíveis (/admin, /delete, /users, /config) "
                "sem autenticação e verificações fracas de JWT ou papéis."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "language": {
                        "type": "string",
                        "description": "Linguagem do código (ex.: 'python', 'javascript', 'typescript') ou 'auto'.",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "scan_network_exposure",
            "description": (
                "Varre o código em busca de validação TLS desabilitada, CORS permissivo (*), "
                "servidor debug em 0.0.0.0 e URLs HTTP em texto claro."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "language": {
                        "type": "string",
                        "description": "Linguagem do código (ex.: 'python', 'javascript', 'env') ou 'auto'.",
                    }
                },
                "required": [],
            },
        },
    },
]

_SEVERITY_RANK: dict[str, int] = {
    "Baixa": 1,
    "Média": 2,
    "Alta": 3,
    "Crítica": 4,
}


@dataclass
class ReviewExecutionResult:
    """Resultado completo de uma execução, incluindo metadados úteis para a interface."""

    report: ReviewReport
    tools_executed: list[str] = field(default_factory=list)
    fallback_reason: str | None = None
    model_used: str | None = None


def get_configured_api_key(override_api_key: str | None = None) -> str | None:
    """Retorna a chave OpenRouter do ambiente (ou override programático), ou None se não configurada."""
    key = (override_api_key or os.getenv("OPENROUTER_API_KEY") or "").strip()
    return key or None


def get_configured_model(override_model: str | None = None) -> str:
    """Retorna o modelo OpenRouter configurado (padrão: z-ai/glm-5)."""
    model = (override_model or os.getenv("OPENROUTER_MODEL") or DEFAULT_OPENROUTER_MODEL).strip()
    return model or DEFAULT_OPENROUTER_MODEL


def get_configured_base_url(override_base_url: str | None = None) -> str:
    """Retorna a URL base do OpenRouter (padrão: https://openrouter.ai/api/v1)."""
    base_url = (
        override_base_url or os.getenv("OPENROUTER_BASE_URL") or DEFAULT_OPENROUTER_BASE_URL
    ).strip()
    return base_url or DEFAULT_OPENROUTER_BASE_URL


def compute_risk_score(findings: list[Finding]) -> RiskScoreLevel:
    """Calcula o nível de risco consolidado a partir da maior severidade dos achados."""
    if not findings:
        return "Baixo"
    max_rank = max(_SEVERITY_RANK.get(finding.severity, 1) for finding in findings)
    if max_rank >= 4:
        return "Crítico"
    if max_rank == 3:
        return "Alto"
    if max_rank == 2:
        return "Moderado"
    return "Baixo"


def _format_numbered_code(code: str) -> str:
    """Formata o código com numeração 1-indexed explícita para evitar alucinação de linhas."""
    lines = code.splitlines()
    width = max(2, len(str(len(lines))))
    return "\n".join(f"{idx:>{width}} | {line}" for idx, line in enumerate(lines, start=1))


def _comment_prefix_for_language(language: str) -> str:
    """Retorna o prefixo de comentário adequado à linguagem para sugestões de fallback."""
    if language in {"javascript", "typescript"}:
        return "//"
    if language == "html":
        return "<!--"
    if language == "sql":
        return "--"
    return "#"


def _build_static_fixed_code(alert: StaticAlert, language: str) -> str:
    """Gera um bloco de sugestão de código enxuto para o modo determinístico (sem IA)."""
    prefix = _comment_prefix_for_language(language)
    suffix = " -->" if language == "html" else ""
    return (
        f"{prefix} Correção recomendada para {alert.rule_id} (linha {alert.line}):{suffix}\n"
        f"{prefix} {alert.default_recommendation}{suffix}\n"
        f"{prefix} Revise o trecho original: {alert.snippet}{suffix}"
    )


def _strict_json_schema_for_model(schema_cls: type[ReviewReport]) -> dict[str, Any]:
    """Gera JSON Schema compatível com `strict: true` no OpenRouter/OpenAI Structured Outputs."""
    schema = copy.deepcopy(schema_cls.model_json_schema())

    def _enforce_strict(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" and "properties" in node:
                node["additionalProperties"] = False
                node["required"] = list(node["properties"].keys())
            for value in node.values():
                _enforce_strict(value)
        elif isinstance(node, list):
            for item in node:
                _enforce_strict(item)

    _enforce_strict(schema)
    return schema


def _extract_json_text(raw_text: str) -> str:
    """Extrai o payload JSON limpo caso o modelo envolva a resposta em cercas Markdown."""
    cleaned = raw_text.strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, re.DOTALL)
    if fenced:
        return fenced.group(1).strip()
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        return cleaned[start : end + 1]
    return cleaned


def build_static_report(
    code: str,
    language: str = "auto",
    filename: str | None = None,
    fallback_note: str | None = None,
) -> ReviewReport:
    """Constrói um ReviewReport válido usando apenas o motor determinístico de regras."""
    normalized = normalize_language(language)
    resolved_language = (
        detect_language(code, filename=filename) if normalized == "auto" else normalized
    )
    alerts = run_all_scans(code=code, language=resolved_language, filename=filename)

    findings = [
        Finding(
            rule_id=alert.rule_id,
            origin="regra_estatica",
            line=alert.line,
            snippet=alert.snippet,
            title=alert.rule_name,
            owasp_category=alert.owasp,
            severity=alert.severity,
            explanation=alert.description,
            fix_suggestion=alert.default_recommendation,
            fixed_code=_build_static_fixed_code(alert, resolved_language),
        )
        for alert in alerts
    ]

    risk_score = compute_risk_score(findings)
    if findings:
        summary = (
            f"Análise executada no modo Somente Regras Estáticas ({resolved_language}). "
            f"Foram detectados {len(findings)} alerta(s) determinístico(s) com risco geral "
            f"{risk_score}. Configure OPENROUTER_API_KEY para ativar a triagem contextual, "
            "filtragem automática de falsos positivos e geração de patches pela IA."
        )
    else:
        summary = (
            f"Análise executada no modo Somente Regras Estáticas ({resolved_language}). "
            "Nenhum padrão inseguro do catálogo rules.yaml foi encontrado."
        )

    if fallback_note:
        summary = f"{summary} ({fallback_note})"

    return ReviewReport(
        language=resolved_language,
        summary=summary,
        risk_score=risk_score,
        findings=findings,
        dismissed_alerts=[],
        analysis_mode="somente_regras",
    )


def _sanitize_ai_report(
    report: ReviewReport,
    code: str,
    resolved_language: str,
) -> ReviewReport:
    """Garante invariantes do contrato: linhas válidas, limite de heurísticas e modo híbrido."""
    lines = code.splitlines()
    total_lines = max(1, len(lines))

    sanitized_findings: list[Finding] = []
    ai_heuristic_count = 0

    for finding in report.findings:
        if finding.line < 1 or finding.line > total_lines:
            continue
        if finding.origin == "heuristica_ia":
            if ai_heuristic_count >= 2:
                continue
            ai_heuristic_count += 1

        actual_snippet = finding.snippet.strip() or lines[finding.line - 1].strip()
        sanitized_findings.append(finding.model_copy(update={"snippet": actual_snippet}))

    sanitized_dismissed = [
        dismissed
        for dismissed in report.dismissed_alerts
        if 1 <= dismissed.line <= total_lines
    ]

    sanitized_findings.sort(
        key=lambda f: (-_SEVERITY_RANK.get(f.severity, 1), f.line, f.rule_id)
    )

    return report.model_copy(
        update={
            "language": report.language or resolved_language,
            "findings": sanitized_findings,
            "dismissed_alerts": sanitized_dismissed,
            "analysis_mode": "hibrido_ia",
            "risk_score": compute_risk_score(sanitized_findings),
        }
    )


def review_code_with_metadata(
    code: str,
    language: str = "auto",
    api_key: str | None = None,
    model: str | None = None,
    filename: str | None = None,
) -> ReviewExecutionResult:
    """Executa revisão híbrida via OpenRouter (Tool Calling -> Structured Output) com fallback."""
    normalized = normalize_language(language)
    resolved_language = (
        detect_language(code, filename=filename) if normalized == "auto" else normalized
    )

    if not code or not code.strip():
        empty_report = ReviewReport(
            language=resolved_language,
            summary="Nenhum código foi fornecido para análise.",
            risk_score="Baixo",
            findings=[],
            dismissed_alerts=[],
            analysis_mode="somente_regras",
        )
        return ReviewExecutionResult(report=empty_report)

    effective_key = get_configured_api_key(api_key)
    if not effective_key:
        report = build_static_report(code=code, language=resolved_language, filename=filename)
        return ReviewExecutionResult(
            report=report,
            tools_executed=list(TOOL_REGISTRY.keys()),
            fallback_reason="OPENROUTER_API_KEY não configurada.",
        )

    effective_model = get_configured_model(model)
    base_url = get_configured_base_url()
    numbered_code = _format_numbered_code(code)
    total_lines = len(code.splitlines())

    initial_user_prompt = (
        f"Analise o código abaixo (linguagem detectada: `{resolved_language}`, "
        f"total de linhas: {total_lines}"
        f"{f', arquivo: `{filename}`' if filename else ''}).\n\n"
        "Primeiro, execute todas as 4 ferramentas de varredura estática "
        "(`scan_secrets`, `scan_web_and_input`, `scan_auth_and_routes`, `scan_network_exposure`). "
        "Depois, avalie cada alerta no contexto das linhas vizinhas para separar achados reais "
        "de falsos positivos.\n\n"
        f"```text\n{numbered_code}\n```"
    )

    tools_called: list[str] = []

    try:
        client = OpenAI(
            api_key=effective_key,
            base_url=base_url,
            default_headers={
                "HTTP-Referer": "https://github.com/codeguard-appsec",
                "X-Title": "CodeGuard AppSec Reviewer",
            },
        )

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": initial_user_prompt},
        ]

        # Etapa 1: Loop explícito e controlado de Tool Calling
        max_tool_turns = 5
        for _ in range(max_tool_turns):
            completion = client.chat.completions.create(
                model=effective_model,
                messages=messages,
                tools=OPENAI_TOOL_SCHEMAS,
                tool_choice="auto",
                temperature=0.1,
            )

            assistant_msg = completion.choices[0].message
            tool_calls = assistant_msg.tool_calls or []

            assistant_record: dict[str, Any] = {
                "role": "assistant",
                "content": assistant_msg.content or "",
            }
            if tool_calls:
                assistant_record["tool_calls"] = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments or "{}",
                        },
                    }
                    for tc in tool_calls
                ]
            messages.append(assistant_record)

            if not tool_calls:
                break

            for tc in tool_calls:
                tool_name = tc.function.name
                tool_fn = TOOL_REGISTRY.get(tool_name)
                if tool_fn is None:
                    tool_output: dict[str, Any] = {
                        "error": f"Ferramenta desconhecida: {tool_name}"
                    }
                else:
                    try:
                        parsed_args = json.loads(tc.function.arguments or "{}")
                    except json.JSONDecodeError:
                        parsed_args = {}
                    call_lang = (
                        parsed_args.get("language", resolved_language)
                        if isinstance(parsed_args, dict)
                        else resolved_language
                    )
                    alerts = tool_fn(code=code, language=call_lang or resolved_language)
                    tools_called.append(tool_name)
                    tool_output = {"alerts": alerts, "count": len(alerts)}

                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(tool_output, ensure_ascii=False),
                    }
                )

        # Garante cobertura completa caso o modelo tenha omitido alguma das 4 ferramentas
        missing_tools = [name for name in TOOL_REGISTRY if name not in tools_called]
        if missing_tools:
            supplemental_results: dict[str, Any] = {}
            for missing_name in missing_tools:
                supplemental_results[missing_name] = TOOL_REGISTRY[missing_name](
                    code=code, language=resolved_language
                )
                tools_called.append(missing_name)
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Resultados complementares das ferramentas de varredura restantes "
                        "para garantir cobertura completa:\n"
                        f"{json.dumps(supplemental_results, ensure_ascii=False)}"
                    ),
                }
            )

        # Etapa 2: Saída Estruturada (Structured Output) validada pelo schema ReviewReport
        schema_dict = _strict_json_schema_for_model(ReviewReport)
        messages.append(
            {
                "role": "user",
                "content": (
                    f"{STRUCTURED_OUTPUT_INSTRUCTION}\n\n"
                    "Retorne EXCLUSIVAMENTE um objeto JSON válido seguindo este schema:\n"
                    f"{json.dumps(schema_dict, ensure_ascii=False)}"
                ),
            }
        )

        try:
            final_completion = client.chat.completions.create(
                model=effective_model,
                messages=messages,
                response_format={
                    "type": "json_schema",
                    "json_schema": {
                        "name": "review_report",
                        "strict": True,
                        "schema": schema_dict,
                    },
                },
                temperature=0.1,
            )
        except Exception as schema_exc:
            # Fallback para modelos no OpenRouter que aceitam apenas json_object
            logger.info(
                "Modelo %s não aceitou json_schema estrito (%s); tentando json_object.",
                effective_model,
                schema_exc,
            )
            final_completion = client.chat.completions.create(
                model=effective_model,
                messages=messages,
                response_format={"type": "json_object"},
                temperature=0.1,
            )

        raw_content = final_completion.choices[0].message.content or ""
        if not raw_content.strip():
            raise ValueError("Resposta vazia do modelo ao gerar ReviewReport estruturado.")

        parsed_report = ReviewReport.model_validate_json(_extract_json_text(raw_content))
        sanitized = _sanitize_ai_report(
            report=parsed_report,
            code=code,
            resolved_language=resolved_language,
        )
        return ReviewExecutionResult(
            report=sanitized,
            tools_executed=tools_called,
            fallback_reason=None,
            model_used=effective_model,
        )

    except Exception as exc:
        logger.warning(
            "Falha na execução do agente OpenRouter (%s); ativando fallback estático: %s",
            effective_model,
            exc,
        )
        reason = f"Fallback automático após erro na API OpenRouter: {type(exc).__name__}"
        fallback_report = build_static_report(
            code=code,
            language=resolved_language,
            filename=filename,
            fallback_note=reason,
        )
        return ReviewExecutionResult(
            report=fallback_report,
            tools_executed=list(TOOL_REGISTRY.keys()),
            fallback_reason=f"{type(exc).__name__}: {exc}",
            model_used=effective_model,
        )


def review_code(
    code: str,
    language: str = "auto",
    api_key: str | None = None,
    model: str | None = None,
    filename: str | None = None,
) -> ReviewReport:
    """Executa a revisão completa do código e retorna diretamente o ReviewReport validado."""
    return review_code_with_metadata(
        code=code,
        language=language,
        api_key=api_key,
        model=model,
        filename=filename,
    ).report


def report_to_markdown(report: ReviewReport) -> str:
    """Converte um ReviewReport em relatório Markdown pronto para exportação."""
    mode_label = (
        "Híbrido com IA (Regras Estáticas + Agente OpenRouter)"
        if report.analysis_mode == "hibrido_ia"
        else "Somente Regras Estáticas (Fallback)"
    )

    lines: list[str] = [
        "# Relatório de Revisão de Código Seguro — CodeGuard",
        "",
        f"- **Linguagem:** `{report.language}`",
        f"- **Modo de Análise:** {mode_label}",
        f"- **Risco Geral:** **{report.risk_score}**",
        f"- **Achados Confirmados:** {len(report.findings)}",
        f"- **Falsos Positivos Descartados:** {len(report.dismissed_alerts)}",
        "",
        "## Resumo Executivo",
        "",
        report.summary,
        "",
        "## Achados Confirmados",
        "",
    ]

    if not report.findings:
        lines.append("Nenhuma vulnerabilidade confirmada neste trecho de código.")
        lines.append("")
    else:
        for idx, finding in enumerate(report.findings, start=1):
            origin_label = (
                "Regra Estática"
                if finding.origin == "regra_estatica"
                else "Heurística IA"
            )
            lines.extend(
                [
                    f"### {idx}. [{finding.severity}] {finding.title} (`{finding.rule_id}`)",
                    "",
                    f"- **Linha:** {finding.line}",
                    f"- **Origem:** {origin_label}",
                    f"- **OWASP Top 10:** {finding.owasp_category}",
                    "",
                    "**Trecho vulnerável:**",
                    "```" + (report.language if report.language != "unknown" else ""),
                    finding.snippet,
                    "```",
                    "",
                    f"**Explicação do risco:** {finding.explanation}",
                    "",
                    f"**Sugestão de correção:** {finding.fix_suggestion}",
                    "",
                    "**Código corrigido proposto:**",
                    "```" + (report.language if report.language != "unknown" else ""),
                    finding.fixed_code,
                    "```",
                    "",
                ]
            )

    lines.extend(["## Falsos Positivos Descartados pela IA", ""])
    if not report.dismissed_alerts:
        lines.append("Nenhum falso positivo descartado nesta análise.")
    else:
        for item in report.dismissed_alerts:
            lines.append(f"- **`{item.rule_id}` (linha {item.line}):** {item.reason}")

    lines.append("")
    return "\n".join(lines)
