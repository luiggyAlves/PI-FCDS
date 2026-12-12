# CodeGuard

**CodeGuard** é uma ferramenta acadêmica leve e explicável de apoio à revisão de código seguro (AppSec). Ela combina um **motor determinístico de regras (`rules/rules.yaml`)** com um **agente de IA via OpenRouter** (modelo padrão `z-ai/glm-5`) para identificar vulnerabilidades, descartar falsos positivos com justificativa contextual, mapear achados ao **OWASP Top 10:2021** e sugerir correções.

---

## Como Rodar o Projeto

### Pré-requisitos
- **Python 3.11+**
- **Git** *(opcional — apenas se for clonar pelo GitHub)*

### 1. Obter os arquivos do projeto

**Clonando pelo GitHub:**

```bash
git clone https://github.com/luiggyAlves/PI-FCDS.git
cd PI-FCDS
```

**Ou baixando o ZIP:** clique em **Code → Download ZIP** no GitHub, extraia o arquivo e abra o terminal na pasta extraída.

### 2. Criar e ativar o ambiente virtual

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Windows (CMD):**
```cmd
python -m venv .venv
.venv\Scripts\activate.bat
```

### 3. Instalar as dependências

```bash
pip install -r requirements.txt
```

### 4. Iniciar a aplicação

#### Opção A — Modo local (sem chave de API)
Funciona 100% offline usando apenas o motor de regras estáticas (`rules/rules.yaml`):

```bash
streamlit run app.py
```

#### Opção B — Modo híbrido com IA (via OpenRouter)
Para ativar a triagem contextual, filtragem de falsos positivos e geração de código corrigido, defina a variável `OPENROUTER_API_KEY` (obtenha uma chave em https://openrouter.ai/keys) antes de iniciar o Streamlit:

**macOS / Linux:**
```bash
export OPENROUTER_API_KEY="sk-or-v1-..."
streamlit run app.py
```
*(Ou em uma linha: `OPENROUTER_API_KEY="sk-or-v1-..." streamlit run app.py`)*

**Windows (PowerShell):**
```powershell
$env:OPENROUTER_API_KEY="sk-or-v1-..."
streamlit run app.py
```

**Alternativa com arquivo `.env`:**
```bash
cp .env.example .env    # No Windows (CMD): copy .env.example .env
```
Preencha o `.env` com sua chave e rode `streamlit run app.py`:
```env
OPENROUTER_API_KEY=sk-or-v1-...
OPENROUTER_MODEL=z-ai/glm-5
```

A interface abrirá automaticamente no navegador em **http://localhost:8501**. Para testar rapidamente, selecione um dos arquivos de exemplo no seletor **Exemplo** da aba **Colar código** e clique em **Analisar**.

### 5. Rodar os testes unitários

Com o ambiente virtual ativado:

```bash
pytest -v
```

---

## Modelos OpenRouter

Quando `OPENROUTER_API_KEY` está configurada, o modelo padrão é `z-ai/glm-5` (configurável via `OPENROUTER_MODEL` ou pelo botão **Trocar modelo** no topo da interface):

- `z-ai/glm-5` (padrão — equilíbrio entre raciocínio, Tool Calling e Structured Outputs)
- `z-ai/glm-5.4` (versão mais recente da linha GLM-5)
- `z-ai/glm-5.3-flash` (mais rápido e econômico)
- `z-ai/glm-5-turbo`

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
Caso `OPENROUTER_API_KEY` não esteja configurada (ou ocorra erro de rede/API), o CodeGuard ativa automaticamente o modo **Somente Regras Estáticas**, mantendo a aplicação 100% funcional offline e retornando um `ReviewReport` válido segundo o schema Pydantic.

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
