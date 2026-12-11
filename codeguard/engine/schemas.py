"""Schemas Pydantic v2 do CodeGuard para alertas estáticos e relatórios de revisão."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["Baixa", "Média", "Alta", "Crítica"]
RiskScoreLevel = Literal["Baixo", "Moderado", "Alto", "Crítico"]
RuleCategory = Literal["secrets", "web_input", "auth_routes", "network"]
FindingOrigin = Literal["regra_estatica", "heuristica_ia"]
AnalysisMode = Literal["hibrido_ia", "somente_regras"]


class RuleDefinition(BaseModel):
    """Definição de uma regra de segurança carregada de rules/rules.yaml."""

    id: str = Field(..., description="Identificador único da regra (ex.: SEC-001).")
    name: str = Field(..., description="Nome curto e legível da regra.")
    category: RuleCategory = Field(..., description="Categoria lógica da varredura.")
    owasp: str = Field(..., description="Categoria correspondente no OWASP Top 10.")
    severity: SeverityLevel = Field(..., description="Severidade padrão da regra.")
    languages: list[str] = Field(
        default_factory=lambda: ["*"],
        description="Lista de linguagens aplicáveis ou ['*'] para todas.",
    )
    patterns: list[str] = Field(..., min_length=1, description="Expressões regulares de detecção.")
    context_safe_patterns: list[str] = Field(
        default_factory=list,
        description="Padrões que indicam mitigação/uso seguro na janela de contexto.",
    )
    context_window: int = Field(
        default=0,
        ge=0,
        description="Número de linhas vizinhas (acima/abaixo) inspecionadas para context_safe_patterns.",
    )
    scan_comments: bool = Field(
        default=False,
        description="Define se linhas contendo apenas comentários também devem ser analisadas.",
    )
    description: str = Field(..., description="Descrição didática do risco detectado.")
    default_recommendation: str = Field(
        ..., description="Recomendação padrão de correção quando operando sem IA."
    )


class StaticAlert(BaseModel):
    """Alerta determinístico gerado pelo motor de regras estáticas."""

    rule_id: str = Field(..., description="ID da regra acionada (ex.: INJ-002).")
    rule_name: str = Field(..., description="Nome da regra acionada.")
    category: RuleCategory = Field(..., description="Categoria da regra.")
    line: int = Field(..., ge=1, description="Número da linha (1-indexed) onde o padrão ocorreu.")
    snippet: str = Field(..., description="Trecho exato da linha analisada.")
    owasp: str = Field(..., description="Mapeamento OWASP Top 10 da regra.")
    severity: SeverityLevel = Field(..., description="Severidade atribuída pela regra.")
    description: str = Field(..., description="Descrição do problema detectado.")
    default_recommendation: str = Field(..., description="Recomendação padrão de mitigação.")


class Finding(BaseModel):
    """Achado confirmado de segurança apresentado no relatório final."""

    rule_id: str = Field(
        ..., description="ID da regra estática (ex.: SEC-001) ou identificador heurístico (ex.: IA-001)."
    )
    origin: FindingOrigin = Field(
        ..., description="Origem do achado: regra estática confirmada ou heurística da IA."
    )
    line: int = Field(..., ge=1, description="Número da linha (1-indexed) no código analisado.")
    snippet: str = Field(..., description="Trecho vulnerável correspondente à linha.")
    title: str = Field(..., description="Título claro e objetivo da vulnerabilidade.")
    owasp_category: str = Field(..., description="Categoria OWASP Top 10 aplicável.")
    severity: SeverityLevel = Field(..., description="Severidade avaliada no contexto.")
    explanation: str = Field(
        ..., description="Explicação didática do risco e do impacto no contexto do código."
    )
    fix_suggestion: str = Field(
        ..., description="Orientação prática de como corrigir o problema."
    )
    fixed_code: str = Field(
        ..., description="Trecho enxuto de código corrigido pronto para aplicação."
    )


class DismissedAlert(BaseModel):
    """Alerta estático avaliado como falso positivo e descartado pela IA."""

    rule_id: str = Field(..., description="ID da regra estática descartada.")
    line: int = Field(..., ge=1, description="Número da linha do alerta descartado.")
    reason: str = Field(..., description="Justificativa contextual para o descarte do falso positivo.")


class ReviewReport(BaseModel):
    """Relatório estruturado completo da revisão de segurança do CodeGuard."""

    language: str = Field(..., description="Linguagem detectada ou informada do código analisado.")
    summary: str = Field(..., description="Resumo executivo didático dos resultados da análise.")
    risk_score: RiskScoreLevel = Field(..., description="Nível de risco geral consolidado.")
    findings: list[Finding] = Field(
        default_factory=list, description="Lista de vulnerabilidades confirmadas."
    )
    dismissed_alerts: list[DismissedAlert] = Field(
        default_factory=list, description="Alertas estáticos descartados como falsos positivos."
    )
    analysis_mode: AnalysisMode = Field(
        ..., description="Modo utilizado na revisão: híbrido com IA ou somente regras estáticas."
    )
