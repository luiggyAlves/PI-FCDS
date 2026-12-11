"""Motor determinístico de análise estática baseado em rules/rules.yaml."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from engine.schemas import RuleCategory, RuleDefinition, StaticAlert

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "rules.yaml"

EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".html": "html",
    ".htm": "html",
    ".jinja": "html",
    ".jinja2": "html",
    ".env": "env",
    ".sql": "sql",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
}

LANGUAGE_ALIASES: dict[str, str] = {
    "py": "python",
    "python3": "python",
    "js": "javascript",
    "node": "javascript",
    "nodejs": "javascript",
    "ts": "typescript",
    "htm": "html",
    "dotenv": "env",
}


def normalize_language(language: str | None) -> str:
    """Normaliza aliases de linguagem para o formato usado em rules.yaml."""
    if not language:
        return "auto"
    cleaned = language.strip().lower()
    return LANGUAGE_ALIASES.get(cleaned, cleaned)


def detect_language(code: str, filename: str | None = None) -> str:
    """Detecta a linguagem a partir da extensão do arquivo ou de heurísticas simples no conteúdo."""
    if filename:
        name_lower = Path(filename).name.lower()
        if name_lower == ".env" or name_lower.startswith(".env."):
            return "env"
        suffix = Path(filename).suffix.lower()
        if suffix in EXTENSION_LANGUAGE_MAP:
            return EXTENSION_LANGUAGE_MAP[suffix]

    stripped = code.strip()
    if not stripped:
        return "unknown"

    # Heurísticas simples e explicáveis por padrões característicos
    ts_signals = [
        r"\binterface\s+\w+\s*\{",
        r"\btype\s+\w+\s*=",
        r":\s*(?:string|number|boolean|Request|Response)\b",
    ]
    js_signals = [
        r"\b(?:const|let|var)\s+\w+\s*=",
        r"\brequire\s*\(",
        r"\bmodule\.exports\b",
        r"\bexpress\s*\(\)",
        r"\bres\.(?:send|json|status)\s*\(",
        r"\bdocument\.(?:getElementById|querySelector|write)\b",
        r"=>\s*\{",
    ]
    py_signals = [
        r"^\s*def\s+\w+\s*\(",
        r"^\s*from\s+\w[\w.]*\s+import\s+",
        r"^\s*import\s+\w+",
        r"@(?:app|bp|router)\.(?:route|get|post|put|delete)\s*\(",
        r"\bFlask\s*\(__name__\)",
        r"\bFastAPI\s*\(",
    ]
    html_signals = [
        r"<!DOCTYPE\s+html>",
        r"<html\b",
        r"<script\b",
        r"\{\{\s*[^}]+\|\s*safe\s*\}\}",
    ]

    if any(re.search(pattern, code, re.MULTILINE) for pattern in html_signals):
        return "html"

    py_score = sum(1 for pattern in py_signals if re.search(pattern, code, re.MULTILINE))
    js_score = sum(1 for pattern in js_signals if re.search(pattern, code, re.MULTILINE))
    ts_score = sum(1 for pattern in ts_signals if re.search(pattern, code, re.MULTILINE))

    if py_score > 0 and py_score >= js_score:
        return "python"
    if ts_score > 0 and js_score > 0:
        return "typescript"
    if js_score > 0:
        return "javascript"

    non_empty_lines = [
        line.strip()
        for line in code.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if non_empty_lines and all(re.match(r"^[A-Z][A-Z0-9_]*\s*=", line) for line in non_empty_lines):
        return "env"

    return "unknown"


@lru_cache(maxsize=4)
def load_rules(rules_path: str | None = None) -> tuple[RuleDefinition, ...]:
    """Carrega e valida o catálogo de regras a partir do arquivo YAML."""
    path = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
    with path.open("r", encoding="utf-8") as handle:
        raw_data: dict[str, Any] = yaml.safe_load(handle) or {}

    raw_rules = raw_data.get("rules", [])
    return tuple(RuleDefinition.model_validate(item) for item in raw_rules)


def get_rules_as_dicts(rules_path: str | None = None) -> list[dict[str, Any]]:
    """Retorna as regras carregadas como dicionários (útil para exibição na interface)."""
    return [rule.model_dump() for rule in load_rules(rules_path)]


def _is_pure_comment(line: str) -> bool:
    """Identifica linhas compostas apenas por comentários de linha única."""
    stripped = line.strip()
    return (
        stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
        or stripped.startswith("<!--")
    )


def _rule_applies_to_language(rule: RuleDefinition, resolved_language: str) -> bool:
    """Verifica se uma regra deve ser aplicada à linguagem detectada."""
    if "*" in rule.languages or resolved_language in ("auto", "unknown"):
        return True
    return resolved_language in {normalize_language(lang) for lang in rule.languages}


def _has_safe_context(
    lines: list[str],
    line_index: int,
    safe_patterns: list[str],
    window: int,
) -> bool:
    """Verifica se algum padrão seguro ocorre na linha atual ou na janela vizinha."""
    if not safe_patterns:
        return False
    start = max(0, line_index - window)
    end = min(len(lines), line_index + window + 1)
    context_block = "\n".join(lines[start:end])
    return any(re.search(pattern, context_block) for pattern in safe_patterns)


def _scan_by_category(
    code: str,
    category: RuleCategory | None = None,
    language: str = "auto",
    filename: str | None = None,
    rules_path: str | None = None,
) -> list[StaticAlert]:
    """Executa regras determinísticas (todas ou filtradas por categoria) linha a linha."""
    if not code or not code.strip():
        return []

    normalized = normalize_language(language)
    resolved_language = (
        detect_language(code, filename=filename) if normalized == "auto" else normalized
    )

    rules = load_rules(rules_path)
    lines = code.splitlines()
    alerts: list[StaticAlert] = []
    seen_hits: set[tuple[str, int]] = set()

    for rule in rules:
        if category is not None and rule.category != category:
            continue
        if not _rule_applies_to_language(rule, resolved_language):
            continue

        compiled_patterns = [re.compile(pattern) for pattern in rule.patterns]

        for idx, raw_line in enumerate(lines):
            if not raw_line.strip():
                continue
            if not rule.scan_comments and _is_pure_comment(raw_line):
                continue

            line_number = idx + 1
            hit_key = (rule.id, line_number)
            if hit_key in seen_hits:
                continue

            if any(regex.search(raw_line) for regex in compiled_patterns):
                if _has_safe_context(lines, idx, rule.context_safe_patterns, rule.context_window):
                    continue
                seen_hits.add(hit_key)
                alerts.append(
                    StaticAlert(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        category=rule.category,
                        line=line_number,
                        snippet=raw_line.strip(),
                        owasp=rule.owasp,
                        severity=rule.severity,
                        description=rule.description,
                        default_recommendation=rule.default_recommendation,
                    )
                )

    alerts.sort(key=lambda alert: (alert.line, alert.rule_id))
    return alerts


def scan_secrets(code: str, language: str = "auto") -> list[dict[str, Any]]:
    """Varre o código em busca de segredos hardcoded, chaves privadas e senhas em texto puro.

    Args:
        code: Código-fonte completo a ser analisado.
        language: Linguagem do código (ex.: 'python', 'javascript', 'env') ou 'auto'.

    Returns:
        Lista de alertas estáticos serializados como dicionários.
    """
    return [
        alert.model_dump()
        for alert in _scan_by_category(code=code, category="secrets", language=language)
    ]


def scan_web_and_input(code: str, language: str = "auto") -> list[dict[str, Any]]:
    """Varre o código em busca de SQL Injection, XSS, execução insegura e falta de validação de entrada.

    Args:
        code: Código-fonte completo a ser analisado.
        language: Linguagem do código (ex.: 'python', 'javascript', 'html') ou 'auto'.

    Returns:
        Lista de alertas estáticos serializados como dicionários.
    """
    return [
        alert.model_dump()
        for alert in _scan_by_category(code=code, category="web_input", language=language)
    ]


def scan_auth_and_routes(code: str, language: str = "auto") -> list[dict[str, Any]]:
    """Varre o código em busca de rotas sensíveis sem autenticação e verificações fracas de JWT/papéis.

    Args:
        code: Código-fonte completo a ser analisado.
        language: Linguagem do código (ex.: 'python', 'javascript', 'typescript') ou 'auto'.

    Returns:
        Lista de alertas estáticos serializados como dicionários.
    """
    return [
        alert.model_dump()
        for alert in _scan_by_category(code=code, category="auth_routes", language=language)
    ]


def scan_network_exposure(code: str, language: str = "auto") -> list[dict[str, Any]]:
    """Varre o código em busca de TLS desabilitado, CORS permissivo, debug em 0.0.0.0 e URLs HTTP em texto claro.

    Args:
        code: Código-fonte completo a ser analisado.
        language: Linguagem do código (ex.: 'python', 'javascript', 'env') ou 'auto'.

    Returns:
        Lista de alertas estáticos serializados como dicionários.
    """
    return [
        alert.model_dump()
        for alert in _scan_by_category(code=code, category="network", language=language)
    ]


def run_all_scans(
    code: str,
    language: str = "auto",
    filename: str | None = None,
) -> list[StaticAlert]:
    """Executa todas as categorias de regras estáticas e retorna alertas ordenados por linha."""
    return _scan_by_category(code=code, category=None, language=language, filename=filename)
