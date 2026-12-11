"""Testes unitários do motor determinístico, schemas Pydantic e modo fallback do CodeGuard."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from pydantic import ValidationError

from agent.reviewer import build_static_report, report_to_markdown, review_code
from engine.scanner import (
    detect_language,
    load_rules,
    run_all_scans,
    scan_auth_and_routes,
    scan_network_exposure,
    scan_secrets,
    scan_web_and_input,
)
from engine.schemas import DismissedAlert, Finding, ReviewReport, StaticAlert

SAMPLES_DIR = PROJECT_ROOT / "samples"

EXPECTED_RULE_IDS = {
    "SEC-001",
    "SEC-002",
    "AUTH-001",
    "AUTH-002",
    "INJ-001",
    "INJ-002",
    "XSS-001",
    "VAL-001",
    "NET-001",
    "NET-002",
}


def _find_line_number(code: str, needle: str) -> int:
    for idx, line in enumerate(code.splitlines(), start=1):
        if needle in line:
            return idx
    raise AssertionError(f"Trecho não encontrado no arquivo de exemplo: {needle!r}")


def test_rules_catalog_contains_all_required_rules() -> None:
    rules = load_rules()
    loaded_ids = {rule.id for rule in rules}
    assert EXPECTED_RULE_IDS.issubset(loaded_ids)
    assert len(rules) >= 10


def test_detect_language_by_filename_and_content() -> None:
    assert detect_language("x = 1", filename="app.py") == "python"
    assert detect_language("const x = 1;", filename="server.js") == "javascript"
    assert detect_language("API_KEY=abc", filename=".env") == "env"
    assert detect_language("from flask import Flask\napp = Flask(__name__)") == "python"
    assert detect_language("const express = require('express');\nconst app = express();") == "javascript"


def test_vulnerable_flask_triggers_expected_alerts_with_exact_lines() -> None:
    sample_path = SAMPLES_DIR / "vulnerable_flask.py"
    code = sample_path.read_text(encoding="utf-8")

    alerts = run_all_scans(code, language="python", filename=sample_path.name)
    assert all(isinstance(alert, StaticAlert) for alert in alerts)

    hits = {(alert.rule_id, alert.line) for alert in alerts}
    triggered_ids = {alert.rule_id for alert in alerts}

    assert EXPECTED_RULE_IDS.issubset(triggered_ids)

    expected_hits = {
        ("SEC-001", _find_line_number(code, "sk-live-")),
        ("SEC-002", _find_line_number(code, 'ADMIN_PASSWORD = "admin12345"')),
        ("SEC-002", _find_line_number(code, "if password == ADMIN_PASSWORD:")),
        ("AUTH-001", _find_line_number(code, '@app.route("/users/search")')),
        ("AUTH-001", _find_line_number(code, '@app.route("/admin/delete"')),
        ("AUTH-002", _find_line_number(code, "verify_signature")),
        ("INJ-001", _find_line_number(code, "shell=True")),
        ("INJ-002", _find_line_number(code, "SELECT id, username, email FROM users")),
        ("XSS-001", _find_line_number(code, "render_template_string(")),
        ("VAL-001", _find_line_number(code, 'request.args.get("username"')),
        ("NET-001", _find_line_number(code, "verify=False")),
        ("NET-001", _find_line_number(code, 'host="0.0.0.0"')),
        ("NET-002", _find_line_number(code, "http://api.pagamentos-legado.interno")),
    }
    assert expected_hits.issubset(hits)


def test_vulnerable_express_triggers_expected_alerts_with_exact_lines() -> None:
    sample_path = SAMPLES_DIR / "vulnerable_express.js"
    code = sample_path.read_text(encoding="utf-8")

    alerts = run_all_scans(code, language="javascript", filename=sample_path.name)
    hits = {(alert.rule_id, alert.line) for alert in alerts}

    expected_hits = {
        ("SEC-001", _find_line_number(code, "JWT_SECRET")),
        ("AUTH-001", _find_line_number(code, 'app.delete("/admin/users/:id"')),
        ("AUTH-002", _find_line_number(code, 'req.headers["x-role"] === "admin"')),
        ("INJ-001", _find_line_number(code, "eval(req.query.expr")),
        ("INJ-002", _find_line_number(code, "SELECT id, name, email FROM users")),
        ("XSS-001", _find_line_number(code, "res.send(`<h1>Perfil de ${name}</h1>`)")),
        ("VAL-001", _find_line_number(code, "req.body.email")),
        ("NET-001", _find_line_number(code, "NODE_TLS_REJECT_UNAUTHORIZED")),
        ("NET-001", _find_line_number(code, "Access-Control-Allow-Origin")),
        ("NET-002", _find_line_number(code, "http://billing.legacy-service.com")),
    }
    assert expected_hits.issubset(hits)


def test_safe_sample_triggers_only_expected_false_positive() -> None:
    sample_path = SAMPLES_DIR / "safe_sample.py"
    code = sample_path.read_text(encoding="utf-8")

    alerts = run_all_scans(code, language="python", filename=sample_path.name)
    expected_fp_line = _find_line_number(code, "password_label =")

    assert len(alerts) == 1
    assert alerts[0].rule_id == "SEC-002"
    assert alerts[0].line == expected_fp_line
    assert "password_label" in alerts[0].snippet


def test_individual_tool_scanners_return_dicts() -> None:
    code = (SAMPLES_DIR / "vulnerable_flask.py").read_text(encoding="utf-8")

    secrets = scan_secrets(code, language="python")
    web_input = scan_web_and_input(code, language="python")
    auth_routes = scan_auth_and_routes(code, language="python")
    network = scan_network_exposure(code, language="python")

    for bucket in (secrets, web_input, auth_routes, network):
        assert isinstance(bucket, list)
        assert len(bucket) > 0
        assert all(isinstance(item, dict) for item in bucket)
        assert all("rule_id" in item and "line" in item for item in bucket)


def test_fallback_static_mode_produces_valid_review_report(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    code = (SAMPLES_DIR / "vulnerable_flask.py").read_text(encoding="utf-8")

    report = review_code(code, language="auto", api_key=None, filename="vulnerable_flask.py")
    assert isinstance(report, ReviewReport)
    assert report.analysis_mode == "somente_regras"
    assert report.language == "python"
    assert report.risk_score == "Crítico"
    assert len(report.findings) >= 10
    assert report.dismissed_alerts == []
    assert all(f.origin == "regra_estatica" for f in report.findings)

    # Validação de serialização/desserialização JSON e exportação Markdown
    reloaded = ReviewReport.model_validate_json(report.model_dump_json())
    assert reloaded == report

    markdown = report_to_markdown(report)
    assert "# Relatório de Revisão de Código Seguro — CodeGuard" in markdown
    assert "SEC-001" in markdown


def test_pydantic_schemas_validation() -> None:
    report = build_static_report("x = 1\n", language="python")
    assert report.risk_score == "Baixo"
    assert report.findings == []

    finding = Finding(
        rule_id="IA-001",
        origin="heuristica_ia",
        line=1,
        snippet="x = 1",
        title="Exemplo",
        owasp_category="A05:2021 - Security Misconfiguration",
        severity="Baixa",
        explanation="Explicação didática.",
        fix_suggestion="Ajuste sugerido.",
        fixed_code="x = 2",
    )
    dismissed = DismissedAlert(
        rule_id="SEC-002",
        line=25,
        reason="Variável password_label representa apenas um texto de interface.",
    )
    hybrid = ReviewReport(
        language="python",
        summary="Resumo de teste.",
        risk_score="Baixo",
        findings=[finding],
        dismissed_alerts=[dismissed],
        analysis_mode="hibrido_ia",
    )
    assert hybrid.dismissed_alerts[0].rule_id == "SEC-002"

    with pytest.raises(ValidationError):
        Finding(
            rule_id="SEC-001",
            origin="invalido",  # type: ignore[arg-type]
            line=1,
            snippet="API_KEY = 'abc'",
            title="Teste",
            owasp_category="A02:2021",
            severity="Crítica",
            explanation="Teste",
            fix_suggestion="Teste",
            fixed_code="API_KEY = os.getenv('API_KEY')",
        )


def test_agent_fallback_on_api_error_and_sanitization(monkeypatch: pytest.MonkeyPatch) -> None:
    import agent.reviewer as reviewer_mod

    def _raise_client(*args, **kwargs):
        raise RuntimeError("Falha simulada de rede")

    monkeypatch.setattr(reviewer_mod, "OpenAI", _raise_client)

    code = (SAMPLES_DIR / "safe_sample.py").read_text(encoding="utf-8")
    result = reviewer_mod.review_code_with_metadata(
        code=code,
        language="python",
        api_key="fake-openrouter-key",
        filename="safe_sample.py",
    )
    assert result.report.analysis_mode == "somente_regras"
    assert result.model_used == reviewer_mod.DEFAULT_OPENROUTER_MODEL
    assert result.fallback_reason is not None
    assert "RuntimeError" in result.fallback_reason
    assert len(result.report.findings) == 1

    # Verifica sanitização de limites (linhas fora do intervalo e no máximo 2 heuristica_ia)
    raw = ReviewReport(
        language="python",
        summary="Teste",
        risk_score="Alto",
        findings=[
            Finding(
                rule_id=f"IA-00{i}",
                origin="heuristica_ia",
                line=1,
                snippet="x = 1",
                title=f"Heurística {i}",
                owasp_category="A05:2021 - Security Misconfiguration",
                severity="Média",
                explanation="Explicação.",
                fix_suggestion="Correção.",
                fixed_code="x = 2",
            )
            for i in range(1, 4)
        ]
        + [
            Finding(
                rule_id="SEC-001",
                origin="regra_estatica",
                line=999,
                snippet="inexistente",
                title="Linha inválida",
                owasp_category="A02:2021 - Cryptographic Failures",
                severity="Crítica",
                explanation="Fora do arquivo.",
                fix_suggestion="N/A",
                fixed_code="N/A",
            )
        ],
        dismissed_alerts=[],
        analysis_mode="hibrido_ia",
    )
    sanitized = reviewer_mod._sanitize_ai_report(raw, code="x = 1\ny = 2\n", resolved_language="python")
    assert len(sanitized.findings) == 2
    assert all(f.origin == "heuristica_ia" for f in sanitized.findings)
    assert sanitized.risk_score == "Moderado"


def test_openrouter_tool_calling_and_structured_output_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    from types import SimpleNamespace

    import agent.reviewer as reviewer_mod

    sample_code = (SAMPLES_DIR / "safe_sample.py").read_text(encoding="utf-8")
    fp_line = _find_line_number(sample_code, "password_label =")
    call_counter = {"n": 0}

    class _FakeCompletions:
        def create(self, **kwargs):
            call_counter["n"] += 1
            if call_counter["n"] == 1:
                tool_calls = [
                    SimpleNamespace(
                        id=f"call_{idx}",
                        function=SimpleNamespace(name=name, arguments='{"language": "python"}'),
                    )
                    for idx, name in enumerate(reviewer_mod.TOOL_REGISTRY.keys(), start=1)
                ]
                msg = SimpleNamespace(content="", tool_calls=tool_calls)
            elif call_counter["n"] == 2:
                msg = SimpleNamespace(content="Triagem concluída.", tool_calls=[])
            else:
                assert "response_format" in kwargs
                payload = {
                    "language": "python",
                    "summary": "Código seguro; o alerta de password_label foi descartado como falso positivo.",
                    "risk_score": "Baixo",
                    "findings": [],
                    "dismissed_alerts": [
                        {
                            "rule_id": "SEC-002",
                            "line": fp_line,
                            "reason": "password_label é apenas um texto de interface (UI), não uma senha.",
                        }
                    ],
                    "analysis_mode": "hibrido_ia",
                }
                msg = SimpleNamespace(content=json.dumps(payload), tool_calls=[])
            return SimpleNamespace(choices=[SimpleNamespace(message=msg)])

    class _FakeOpenAI:
        def __init__(self, **kwargs):
            assert kwargs["base_url"] == reviewer_mod.DEFAULT_OPENROUTER_BASE_URL
            self.chat = SimpleNamespace(completions=_FakeCompletions())

    monkeypatch.setattr(reviewer_mod, "OpenAI", _FakeOpenAI)

    result = reviewer_mod.review_code_with_metadata(
        code=sample_code,
        language="python",
        api_key="sk-or-v1-test",
        model="z-ai/glm-5",
        filename="safe_sample.py",
    )
    assert result.fallback_reason is None
    assert result.model_used == "z-ai/glm-5"
    assert set(result.tools_executed) == set(reviewer_mod.TOOL_REGISTRY.keys())
    assert result.report.analysis_mode == "hibrido_ia"
    assert result.report.risk_score == "Baixo"
    assert result.report.findings == []
    assert len(result.report.dismissed_alerts) == 1
    assert result.report.dismissed_alerts[0].rule_id == "SEC-002"
    assert result.report.dismissed_alerts[0].line == fp_line


def test_rule_data_001_detects_weak_hash_and_insecure_cookies() -> None:
    rules = load_rules()
    assert "DATA-001" in {rule.id for rule in rules}

    py_code = "\n".join(
        [
            "import hashlib",
            "senha_hash = hashlib.md5(senha.encode()).hexdigest()",
            "digest = hashlib.sha1(data).hexdigest()",
            "checksum = hashlib.md5(arquivo, usedforsecurity=False).hexdigest()",
            "seguro = hashlib.sha256(data).hexdigest()",
            "resp.set_cookie('session', sid)",
            "resp.set_cookie('session', sid, secure=True, httponly=True, samesite='Lax')",
            "SESSION_COOKIE_SECURE = False",
        ]
    )
    py_hits = {a.line for a in run_all_scans(py_code, language="python") if a.rule_id == "DATA-001"}
    assert py_hits == {2, 3, 6, 8}

    js_code = "\n".join(
        [
            "const h = crypto.createHash('md5').update(senha).digest('hex');",
            "const ok = crypto.createHash('sha256').update(data).digest('hex');",
            "res.cookie('sid', token);",
            "res.cookie('sid', sid, { httpOnly: true, secure: true });",
        ]
    )
    js_hits = {
        a.line for a in run_all_scans(js_code, language="javascript") if a.rule_id == "DATA-001"
    }
    assert js_hits == {1, 3}


def test_rule_sec_001_detects_generic_and_short_secrets() -> None:
    code = "\n".join(
        [
            'const token: string = "abcd1234efgh5678";',
            "app.config['SECRET_KEY'] = 'dev'",
            'SECRET_KEY = "x9"',
            'GITHUB_TOKEN = "ghx_0123456789abcdef"',
            'secret_label = "Digite seu segredo aqui"',
            'token = request.headers.get("Authorization")',
            'SECRET_KEY = os.getenv("SECRET_KEY")',
        ]
    )
    hits = {a.line for a in run_all_scans(code) if a.rule_id == "SEC-001"}
    assert hits == {1, 2, 3, 4}
