"""Interface web Streamlit do CodeGuard — Revisão de Código Seguro."""

from __future__ import annotations

import html
from pathlib import Path

import streamlit as st

from agent.reviewer import (
    DEFAULT_OPENROUTER_MODEL,
    RECOMMENDED_OPENROUTER_MODELS,
    ReviewExecutionResult,
    get_configured_api_key,
    get_configured_model,
    report_to_markdown,
    review_code_with_metadata,
)
from engine.scanner import detect_language, get_rules_as_dicts
from engine.schemas import Finding, ReviewReport

BASE_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = BASE_DIR / "samples"

SAMPLE_PLACEHOLDER = "Carregar exemplo..."
SAMPLE_FILES: dict[str, tuple[str, str]] = {
    "Flask vulnerável (Python)": ("vulnerable_flask.py", "python"),
    "Express vulnerável (JavaScript)": ("vulnerable_express.js", "javascript"),
    "Código seguro com falso positivo (Python)": ("safe_sample.py", "python"),
}

LANGUAGE_OPTIONS = [
    "auto",
    "python",
    "javascript",
    "typescript",
    "html",
    "env",
    "sql",
]

SEVERITY_STYLES: dict[str, tuple[str, str, str]] = {
    "Crítica": ("rgba(239, 68, 68, 0.14)", "#EF4444", "rgba(239, 68, 68, 0.32)"),
    "Alta": ("rgba(249, 115, 22, 0.14)", "#F97316", "rgba(249, 115, 22, 0.32)"),
    "Média": ("rgba(234, 179, 8, 0.14)", "#CA8A04", "rgba(234, 179, 8, 0.32)"),
    "Baixa": ("rgba(59, 130, 246, 0.14)", "#3B82F6", "rgba(59, 130, 246, 0.32)"),
}

RISK_STYLES: dict[str, tuple[str, str, str]] = {
    "Crítico": ("rgba(239, 68, 68, 0.14)", "#EF4444", "rgba(239, 68, 68, 0.32)"),
    "Alto": ("rgba(249, 115, 22, 0.14)", "#F97316", "rgba(249, 115, 22, 0.32)"),
    "Moderado": ("rgba(234, 179, 8, 0.14)", "#CA8A04", "rgba(234, 179, 8, 0.32)"),
    "Baixo": ("rgba(34, 197, 94, 0.14)", "#22C55E", "rgba(34, 197, 94, 0.32)"),
}

st.set_page_config(
    page_title="CodeGuard",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
    [data-testid="stSidebar"],
    [data-testid="collapsedControl"] {
        display: none;
    }

    .block-container {
        max-width: 960px;
        padding-top: 2rem;
        padding-bottom: 3rem;
    }

    textarea {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace !important;
        font-size: 0.86rem !important;
        line-height: 1.55 !important;
    }

    .cg-title {
        font-size: 1.65rem;
        font-weight: 650;
        letter-spacing: -0.025em;
        margin: 0;
        line-height: 1.2;
    }

    .cg-subtitle {
        font-size: 0.92rem;
        opacity: 0.68;
        margin: 0.3rem 0 0 0;
    }

    .cg-status-row {
        display: flex;
        align-items: center;
        justify-content: flex-end;
        gap: 0.45rem;
        font-size: 0.82rem;
        opacity: 0.85;
    }

    .cg-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        display: inline-block;
        flex-shrink: 0;
    }

    .cg-dot-online {
        background-color: #22C55E;
    }

    .cg-dot-local {
        background-color: #94A3B8;
    }

    .cg-tag {
        display: inline-block;
        padding: 0.14rem 0.52rem;
        border-radius: 6px;
        font-size: 0.76rem;
        font-weight: 550;
        margin-right: 0.35rem;
        border: 1px solid rgba(148, 163, 184, 0.25);
        background-color: rgba(148, 163, 184, 0.1);
        vertical-align: middle;
    }

    .cg-summary-box {
        border: 1px solid rgba(148, 163, 184, 0.22);
        border-radius: 8px;
        padding: 0.95rem 1.1rem;
        margin: 0.6rem 0 1rem 0;
        background-color: rgba(148, 163, 184, 0.04);
    }

    .cg-summary-meta {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.4rem;
        margin-bottom: 0.55rem;
    }

    .cg-summary-text {
        margin: 0;
        font-size: 0.92rem;
        line-height: 1.5;
        opacity: 0.9;
    }

    .cg-rule-item {
        padding: 0.75rem 0;
        border-bottom: 1px solid rgba(148, 163, 184, 0.16);
    }

    .cg-rule-item:last-child {
        border-bottom: none;
    }

    .cg-rule-header {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.4rem;
        margin-bottom: 0.3rem;
    }

    .cg-rule-id {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.8rem;
        font-weight: 600;
        opacity: 0.9;
    }

    .cg-rule-name {
        font-weight: 600;
        font-size: 0.92rem;
    }

    .cg-rule-desc {
        margin: 0;
        font-size: 0.86rem;
        opacity: 0.78;
        line-height: 1.45;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def _render_tag(text: str, style: tuple[str, str, str] | None = None) -> str:
    safe_text = html.escape(text)
    if style is None:
        return f'<span class="cg-tag">{safe_text}</span>'
    bg, fg, border = style
    return (
        f'<span class="cg-tag" style="background-color:{bg};color:{fg};border-color:{border};">'
        f"{safe_text}</span>"
    )


def _on_sample_change() -> None:
    choice = st.session_state.get("sample_selector", SAMPLE_PLACEHOLDER)
    if choice not in SAMPLE_FILES:
        return
    filename, lang = SAMPLE_FILES[choice]
    sample_path = SAMPLES_DIR / filename
    if sample_path.exists():
        st.session_state["pasted_code"] = sample_path.read_text(encoding="utf-8")
        st.session_state["selected_language"] = lang
        st.session_state["active_filename"] = filename


def _clear_editor() -> None:
    st.session_state["pasted_code"] = ""
    st.session_state["selected_language"] = "auto"
    st.session_state["active_filename"] = None
    st.session_state["sample_selector"] = SAMPLE_PLACEHOLDER


def _render_finding_card(finding: Finding, code_lang: str) -> None:
    origin_text = "Regra estática" if finding.origin == "regra_estatica" else "Heurística IA"
    header = f"{finding.severity} · {finding.rule_id} — {finding.title} (linha {finding.line})"

    with st.expander(header, expanded=finding.severity in {"Crítica", "Alta"}):
        sev_style = SEVERITY_STYLES.get(finding.severity)
        tags_html = (
            _render_tag(finding.severity, sev_style)
            + _render_tag(origin_text)
            + _render_tag(finding.owasp_category)
            + _render_tag(f"Linha {finding.line}")
        )
        st.markdown(tags_html, unsafe_allow_html=True)

        st.markdown("**Trecho identificado**")
        st.code(finding.snippet, language=None if code_lang == "unknown" else code_lang)

        st.markdown("**Risco**")
        st.write(finding.explanation)

        st.markdown("**Correção sugerida**")
        st.write(finding.fix_suggestion)
        st.code(finding.fixed_code, language=None if code_lang == "unknown" else code_lang)


def _render_report(result: ReviewExecutionResult) -> None:
    report: ReviewReport = result.report

    st.divider()

    header_col, exp_md_col, exp_json_col = st.columns([3, 1, 1], vertical_alignment="center")
    header_col.subheader("Resultado da análise")

    exp_md_col.download_button(
        label="Baixar .md",
        data=report_to_markdown(report),
        file_name="codeguard_report.md",
        mime="text/markdown",
        use_container_width=True,
    )
    exp_json_col.download_button(
        label="Baixar .json",
        data=report.model_dump_json(indent=2),
        file_name="codeguard_report.json",
        mime="application/json",
        use_container_width=True,
    )

    risk_style = RISK_STYLES.get(report.risk_score)
    if report.analysis_mode == "hibrido_ia":
        model_label = f" ({result.model_used})" if result.model_used else ""
        mode_tag = _render_tag(f"Regras + IA{model_label}")
    else:
        mode_tag = _render_tag("Somente regras estáticas")

    meta_html = (
        _render_tag(f"Risco {report.risk_score.lower()}", risk_style)
        + _render_tag(report.language)
        + mode_tag
    )
    st.markdown(
        f"""
        <div class="cg-summary-box">
            <div class="cg-summary-meta">{meta_html}</div>
            <p class="cg-summary-text">{html.escape(report.summary)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if (
        report.analysis_mode == "somente_regras"
        and result.fallback_reason
        and "não configurada" not in result.fallback_reason
    ):
        st.caption(f"Fallback para regras estáticas: `{result.fallback_reason}`")

    counts = {
        sev: sum(1 for item in report.findings if item.severity == sev)
        for sev in ("Crítica", "Alta", "Média", "Baixa")
    }

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Achados", len(report.findings))
    c2.metric("Crítica", counts["Crítica"])
    c3.metric("Alta", counts["Alta"])
    c4.metric("Média", counts["Média"])
    c5.metric("Baixa", counts["Baixa"])
    c6.metric("Descartados", len(report.dismissed_alerts))

    if not report.findings:
        st.caption("Nenhuma vulnerabilidade confirmada para o código analisado.")
    else:
        available_severities = [
            sev for sev in ("Crítica", "Alta", "Média", "Baixa") if counts[sev] > 0
        ]
        available_owasp = sorted({item.owasp_category for item in report.findings})

        if len(available_severities) > 1 or len(available_owasp) > 1:
            f_col1, f_col2 = st.columns(2)
            selected_severities = f_col1.multiselect(
                "Severidade",
                options=available_severities,
                default=available_severities,
            )
            selected_owasp = f_col2.multiselect(
                "Categoria OWASP",
                options=available_owasp,
                default=available_owasp,
            )
        else:
            selected_severities = available_severities
            selected_owasp = available_owasp

        filtered_findings = [
            item
            for item in report.findings
            if item.severity in selected_severities and item.owasp_category in selected_owasp
        ]

        st.caption(f"{len(filtered_findings)} de {len(report.findings)} achado(s)")
        for finding in filtered_findings:
            _render_finding_card(finding, report.language)

    if report.dismissed_alerts:
        with st.expander(
            f"Falsos positivos descartados ({len(report.dismissed_alerts)})",
            expanded=True,
        ):
            for item in report.dismissed_alerts:
                st.markdown(f"- **`{item.rule_id}` (linha {item.line}):** {item.reason}")
    elif report.analysis_mode == "hibrido_ia":
        st.caption("Nenhum alerta estático foi descartado como falso positivo.")


def _render_rules_tab(rules: list[dict[str, str]]) -> None:
    items_html: list[str] = []
    for rule in rules:
        sev_style = SEVERITY_STYLES.get(rule["severity"])
        items_html.append(
            f"""
            <div class="cg-rule-item">
                <div class="cg-rule-header">
                    <span class="cg-rule-id">{html.escape(rule['id'])}</span>
                    <span class="cg-rule-name">{html.escape(rule['name'])}</span>
                    {_render_tag(rule['severity'], sev_style)}
                    {_render_tag(rule['owasp'])}
                </div>
                <p class="cg-rule-desc">{html.escape(rule['description'])}</p>
            </div>
            """
        )
    st.markdown("".join(items_html), unsafe_allow_html=True)


def main() -> None:
    configured_model = get_configured_model() or DEFAULT_OPENROUTER_MODEL

    if "pasted_code" not in st.session_state:
        st.session_state["pasted_code"] = ""
    if "selected_language" not in st.session_state:
        st.session_state["selected_language"] = "auto"
    if "active_filename" not in st.session_state:
        st.session_state["active_filename"] = None
    if "sample_selector" not in st.session_state:
        st.session_state["sample_selector"] = SAMPLE_PLACEHOLDER
    if "session_model" not in st.session_state:
        st.session_state["session_model"] = configured_model

    effective_key = get_configured_api_key()
    rules = get_rules_as_dicts()

    # Cabeçalho compacto
    title_col, status_col = st.columns([3, 2], vertical_alignment="center")
    with title_col:
        st.markdown(
            """
            <h1 class="cg-title">CodeGuard</h1>
            <p class="cg-subtitle">Revisão de segurança de código com regras estáticas e triagem contextual.</p>
            """,
            unsafe_allow_html=True,
        )

    with status_col:
        if effective_key:
            st.markdown(
                f"""
                <div class="cg-status-row">
                    <span class="cg-dot cg-dot-online"></span>
                    <span>IA ativa · <code>{html.escape(st.session_state['session_model'])}</code></span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            _, pop_col = st.columns([1.2, 1])
            with pop_col:
                with st.popover("Trocar modelo", use_container_width=True):
                    model_presets = list(RECOMMENDED_OPENROUTER_MODELS)
                    if configured_model not in model_presets:
                        model_presets.insert(0, configured_model)
                    model_presets.append("Personalizado...")

                    current_model = st.session_state["session_model"]
                    preset_index = (
                        model_presets.index(current_model)
                        if current_model in model_presets
                        else len(model_presets) - 1
                    )
                    selected_preset = st.selectbox(
                        "Modelo OpenRouter",
                        options=model_presets,
                        index=preset_index,
                    )
                    if selected_preset == "Personalizado...":
                        custom = st.text_input(
                            "ID do modelo",
                            value=current_model,
                            placeholder="ex.: z-ai/glm-5",
                        ).strip()
                        st.session_state["session_model"] = custom or DEFAULT_OPENROUTER_MODEL
                    else:
                        st.session_state["session_model"] = selected_preset
        else:
            st.markdown(
                """
                <div class="cg-status-row">
                    <span class="cg-dot cg-dot-local"></span>
                    <span>Modo local (somente regras)</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            _, pop_col = st.columns([1.4, 1])
            with pop_col:
                with st.popover("Ativar IA", use_container_width=True):
                    st.caption("Defina `OPENROUTER_API_KEY` no terminal antes de iniciar:")
                    st.code('export OPENROUTER_API_KEY="sua-chave"\nstreamlit run app.py', language="bash")

    session_model = st.session_state["session_model"]

    st.markdown("<div style='height: 0.6rem;'></div>", unsafe_allow_html=True)

    tab_paste, tab_upload, tab_rules = st.tabs(
        ["Colar código", "Enviar arquivo", f"Regras ({len(rules)})"]
    )

    code_to_analyze = ""
    language_to_use = "auto"
    filename_to_use: str | None = None
    analyze_pasted = False
    analyze_uploaded = False

    with tab_paste:
        col_lang, col_sample = st.columns([1, 2])
        with col_lang:
            st.selectbox(
                "Linguagem",
                options=LANGUAGE_OPTIONS,
                key="selected_language",
            )
        with col_sample:
            st.selectbox(
                "Exemplo",
                options=[SAMPLE_PLACEHOLDER, *SAMPLE_FILES.keys()],
                key="sample_selector",
                on_change=_on_sample_change,
            )

        pasted_code = st.text_area(
            "Código",
            key="pasted_code",
            height=300,
            placeholder="Cole código Python, JavaScript, TypeScript, HTML, SQL ou .env...",
            label_visibility="collapsed",
        )

        act_col1, act_col2, meta_col = st.columns([1, 0.8, 3.2], vertical_alignment="center")
        analyze_pasted = act_col1.button(
            "Analisar",
            type="primary",
            key="btn_analyze_paste",
            use_container_width=True,
        )
        act_col2.button(
            "Limpar",
            key="btn_clear_paste",
            on_click=_clear_editor,
            disabled=not bool(pasted_code.strip()),
            use_container_width=True,
        )
        if st.session_state.get("active_filename"):
            line_count = len(pasted_code.splitlines())
            meta_col.caption(f"`{st.session_state['active_filename']}` · {line_count} linhas")
        elif pasted_code.strip():
            meta_col.caption(f"{len(pasted_code.splitlines())} linhas")

        if analyze_pasted:
            code_to_analyze = pasted_code
            language_to_use = st.session_state["selected_language"]
            filename_to_use = st.session_state.get("active_filename")

    with tab_upload:
        uploaded_file = st.file_uploader(
            "Selecione um arquivo",
            type=["py", "js", "ts", "jsx", "tsx", "html", "htm", "env", "sql", "txt"],
            label_visibility="collapsed",
        )
        uploaded_code = ""
        if uploaded_file is not None:
            uploaded_code = uploaded_file.getvalue().decode("utf-8", errors="replace")
            detected = detect_language(uploaded_code, filename=uploaded_file.name)
            st.caption(
                f"`{uploaded_file.name}` · {len(uploaded_code.splitlines())} linhas · {detected}"
            )
            with st.expander("Visualizar arquivo", expanded=False):
                st.code(uploaded_code, language=None if detected == "unknown" else detected)

        up_act_col, _ = st.columns([1, 4])
        analyze_uploaded = up_act_col.button(
            "Analisar",
            type="primary",
            key="btn_analyze_upload",
            disabled=uploaded_file is None,
            use_container_width=True,
        )
        if analyze_uploaded and uploaded_file is not None:
            code_to_analyze = uploaded_code
            language_to_use = "auto"
            filename_to_use = uploaded_file.name

    with tab_rules:
        _render_rules_tab(rules)

    if code_to_analyze.strip():
        spinner_msg = (
            f"Analisando código ({session_model})..."
            if effective_key
            else "Executando regras estáticas..."
        )
        with st.spinner(spinner_msg):
            execution = review_code_with_metadata(
                code=code_to_analyze,
                language=language_to_use,
                model=session_model,
                filename=filename_to_use,
            )
        st.session_state["last_execution"] = execution
    elif analyze_pasted or analyze_uploaded:
        st.warning("Informe um trecho de código ou selecione um arquivo antes de analisar.")

    if "last_execution" in st.session_state:
        _render_report(st.session_state["last_execution"])


if __name__ == "__main__":
    main()
