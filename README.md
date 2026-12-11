# CodeGuard

**CodeGuard** é uma ferramenta acadêmica leve, explicável e funcional de apoio à revisão de código seguro (AppSec). Ela combina um **motor determinístico de regras (`rules/rules.yaml`)** com um **agente de IA com Tool Calling e Structured Outputs** via **OpenRouter** (modelo padrão **`z-ai/glm-5`**) para identificar vulnerabilidades, descartar falsos positivos com justificativa contextual, mapear achados ao **OWASP Top 10:2021** e propor correções didáticas.

---

## Arquitetura

```text
Código (colado ou upload)
        │
        ▼
┌───────────────────────────────────────────┐
│  Agente CodeGuard (agent/reviewer.py)     │
│  1. Tool Calling explícito (4 scanners)   │
│  2. Triagem contextual (reais vs FP)      │
│  3. Structured Output (ReviewReport JSON) │
└───────────────┬───────────────────────────┘
                │ invoca funções puras
                ▼
┌───────────────────────────────────────────┐
│  Motor Determinístico (engine/scanner.py) │
│  • scan_secrets                           │
│  • scan_web_and_input                     │
│  • scan_auth_and_routes                   │
│  • scan_network_exposure                  │
└───────────────┬───────────────────────────┘
                │ carrega e valida
                ▼
       rules/rules.yaml (11 regras)
```

### Modo Fallback Offline (`somente_regras`)
Caso a variável `OPENROUTER_API_KEY` não esteja configurada (ou ocorra erro de rede/API), o CodeGuard ativa automaticamente o modo **Somente Regras Estáticas**, mantendo a aplicação 100% funcional offline e retornando um `ReviewReport` válido segundo o schema Pydantic.

---

## Estrutura do Projeto

```text
./
├── app.py                     # Interface web Streamlit
├── requirements.txt           # Dependências Python
├── .env.example               # Exemplo de configuração de ambiente
├── README.md                  # Documentação do projeto
├── rules/
│   └── rules.yaml             # Catálogo editável de 11 regras de segurança
├── engine/
│   ├── __init__.py
│   ├── schemas.py             # Modelos Pydantic v2 (StaticAlert, Finding, DismissedAlert, ReviewReport)
│   └── scanner.py             # Motor determinístico e ferramentas de varredura
├── agent/
│   ├── __init__.py
│   ├── prompt.py              # System prompt pedagógico do agente CodeGuard
│   └── reviewer.py            # Orquestrador Tool Calling + Structured Outputs + Fallback
├── samples/
│   ├── vulnerable_flask.py    # Exemplo Python/Flask com múltiplas vulnerabilidades
│   ├── vulnerable_express.js  # Exemplo Node/Express com XSS, SQLi e rota sem auth
│   └── safe_sample.py         # Exemplo seguro com falso positivo proposital (password_label)
└── tests/
    └── test_scanner.py        # Testes unitários do motor, schemas e modo fallback
```

---

## Instalação

Pré-requisito: **Python 3.11+**.

```bash
python3 -m venv .venv
source .venv/bin/activate  # No Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Configuração da API OpenRouter (via terminal ou `.env`)

Defina a variável de ambiente `OPENROUTER_API_KEY` diretamente no terminal antes de executar o Streamlit (obtenha em https://openrouter.ai/keys):

```bash
export OPENROUTER_API_KEY="sk-or-v1-..."
streamlit run app.py
```

Ou passe a chave inline em uma única linha:

```bash
OPENROUTER_API_KEY="sk-or-v1-..." streamlit run app.py
```

Alternativamente, copie o arquivo de exemplo e preencha o `.env`:

```bash
cp .env.example .env
```

Edite `.env`:

```env
OPENROUTER_API_KEY=sk-or-v1-...
OPENROUTER_MODEL=z-ai/glm-5
```

Modelos recomendados da família GLM-5 disponíveis diretamente no seletor da interface:
- `z-ai/glm-5` (padrão — ótimo equilíbrio entre raciocínio, Tool Calling e Structured Outputs)
- `z-ai/glm-5.4` (versão mais recente da linha GLM-5)
- `z-ai/glm-5.3-flash` (mais rápido e econômico)
- `z-ai/glm-5-turbo`

---

## Como Executar

### Iniciar a aplicação Streamlit

```bash
source .venv/bin/activate
streamlit run app.py
```

### Rodar os testes unitários

```bash
source .venv/bin/activate
pytest -v
```

---

## Regras Incluídas (`rules/rules.yaml`)

| ID | Nome | Categoria | OWASP Top 10 | Severidade |
|---|---|---|---|---|
| `SEC-001` | Segredos hardcoded no código-fonte | `secrets` | A02:2021 - Cryptographic Failures | Crítica |
| `SEC-002` | Senha em texto puro ou comparação direta sem hash | `secrets` | A07:2021 - Identification and Authentication Failures | Alta |
| `DATA-001` | Proteção inadequada de dados (hash fraco ou cookie inseguro) | `secrets` | A02:2021 - Cryptographic Failures | Alta |
| `AUTH-001` | Rota sensível sem proteção de autenticação | `auth_routes` | A01:2021 - Broken Access Control | Alta |
| `AUTH-002` | Autenticação ou autorização fraca | `auth_routes` | A07:2021 - Identification and Authentication Failures | Crítica |
| `INJ-001` | Injeção de código ou comandos do sistema operacional | `web_input` | A03:2021 - Injection | Crítica |
| `INJ-002` | Potencial SQL Injection por montagem dinâmica de query | `web_input` | A03:2021 - Injection | Crítica |
| `XSS-001` | Renderização de conteúdo vulnerável a Cross-Site Scripting (XSS) | `web_input` | A03:2021 - Injection | Alta |
| `VAL-001` | Validação insuficiente de entrada controlada pelo usuário | `web_input` | A03:2021 - Injection | Média |
| `NET-001` | Configuração insegura de rede, TLS ou CORS | `network` | A05:2021 - Security Misconfiguration | Alta |
| `NET-002` | Comunicação em texto claro usando HTTP inseguro | `network` | A02:2021 - Cryptographic Failures | Média |
