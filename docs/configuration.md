# Configuration

Complete reference for all Fackel configuration options: environment variables,
model selection, API keys, CLI options, and infrastructure setup.

---

## Table of contents

- [Environment variables](#environment-variables)
  - [Required](#required)
  - [Model selection](#model-selection)
    - [LLM providers](#llm-providers)
    - [OpenRouter: setup and recommended models](#openrouter-setup-and-recommended-models)
  - [Provider API keys](#provider-api-keys)
  - [Tool timeouts](#tool-timeouts)
  - [Operational settings](#operational-settings)
  - [Checkpointer](#checkpointer)
  - [Persistence (file-based JSONL store)](#persistence-file-based-jsonl-store)
  - [Observability — LangSmith tracing](#observability--langsmith-tracing)
- [CLI options](#cli-options)
- [Provider key gating](#provider-key-gating)
- [.env file](#env-file)
- [Python API configuration](#python-api-configuration)
- [Docker](#docker)

---

## Environment variables

### Required

| Variable | Description |
|----------|-------------|
| `OPENAI_API_KEY` | OpenAI API key. Required while any agent uses the `openai` provider (the default). |

Fackel needs **one LLM credential** for the provider(s) your agents resolve to:
`OPENAI_API_KEY` (default), `OPENROUTER_API_KEY`, `GITHUB_TOKEN` (copilot), or none for
a local Ollama. Everything else has sensible defaults or degrades gracefully. See
[LLM providers](#llm-providers).

### Model selection

Each agent reads its model from a dedicated environment variable, falling back to
`gpt-5-mini` (the `FACKEL_DEFAULT_MODEL` default in `src/fackel/settings.py`).

| Variable | Agent | Default |
|----------|-------|---------|
| `FACKEL_MODEL_OSINT` | OSINT ReAct agent | `gpt-5-mini` |
| `FACKEL_MODEL_PORT_SCAN` | Port scan ReAct agent | `gpt-5-mini` |
| `FACKEL_MODEL_VULN_SCAN` | Vulnerability scan ReAct agent | `gpt-5-mini` |
| `FACKEL_MODEL_TRIAGE` | Triage structured output | `gpt-5-mini` |
| `FACKEL_MODEL_REPORT` | Report synthesis | `gpt-5-mini` |
| `FACKEL_MODEL_JUDGE` | Phase quality evaluator | `gpt-5-mini` |
| `FACKEL_MODEL_REVIEW` | Report reviewer | `gpt-5-mini` |
| `FACKEL_MODEL_QUERY` | `fackel query` Q&A | `gpt-5-mini` |

The naming convention is `FACKEL_MODEL_{AGENT_NAME}` where `AGENT_NAME` is
uppercase. The lookup function:

```python
def get_model(agent_name: str) -> str:
    env_var = f"FACKEL_MODEL_{agent_name.upper()}"
    return os.getenv(env_var, "gpt-5-mini")
```

#### Examples

```bash
# Use GPT-4o for report generation (higher quality prose)
export FACKEL_MODEL_REPORT=gpt-4o

# Use a cheaper model for OSINT (mostly tool orchestration)
export FACKEL_MODEL_OSINT=gpt-4o-mini

# Use Claude for all agents
export FACKEL_MODEL_OSINT=claude-sonnet-4-20250514
export FACKEL_MODEL_PORT_SCAN=claude-sonnet-4-20250514
export FACKEL_MODEL_VULN_SCAN=claude-sonnet-4-20250514
export FACKEL_MODEL_TRIAGE=claude-sonnet-4-20250514
export FACKEL_MODEL_REPORT=claude-sonnet-4-20250514
export FACKEL_MODEL_JUDGE=claude-sonnet-4-20250514
```

#### LLM providers

Fackel uses LangChain's `init_chat_model` and supports **OpenAI** (default), **OpenRouter**
(hundreds of models behind one key), **Ollama** (local-first), **GitHub Models API** (Copilot),
and any **custom OpenAI-compatible endpoint**. Providers are mixed freely per agent through the
`provider:model` prefix, and the registry lives in `src/fackel/llm/providers.py`.

Run `fackel scan <target> --check-providers` to see the provider, model and credential each
agent resolves to. The scan also aborts at start-up (exit code 2) when an agent resolves to a
provider whose credential is missing, instead of failing mid-scan.

**OpenAI** is the default. Set `OPENAI_API_KEY` and optionally `FACKEL_DEFAULT_MODEL`:

```bash
export OPENAI_API_KEY=sk-...
export FACKEL_DEFAULT_MODEL=gpt-5-mini
```

#### OpenRouter: setup and recommended models

[OpenRouter](https://openrouter.ai) gives one key access to hundreds of models (DeepSeek,
OpenAI, Anthropic, Google, Meta, ...; [model list](https://openrouter.ai/models)). Models are
addressed by their OpenRouter slug behind the `openrouter:` prefix. It is the easiest way to run
Fackel on cheap, non-OpenAI models, and you do **not** need an `OPENAI_API_KEY` when every agent
uses it.

**1. Create a key** at <https://openrouter.ai/keys> and add credit to the account.

**2. Put the recommended preset in your `.env`** (also available, commented, in `.env.example`):

```bash
OPENROUTER_API_KEY=sk-or-...

FACKEL_LLM_PROVIDER=openrouter
FACKEL_DEFAULT_MODEL=deepseek/deepseek-v4.1-flash

FACKEL_MODEL_OSINT=openrouter:deepseek/deepseek-v4.1-flash
FACKEL_MODEL_PORT_SCAN=openrouter:deepseek/deepseek-v4.1-flash
FACKEL_MODEL_VULN_SCAN=openrouter:deepseek/deepseek-v4.1-flash
FACKEL_MODEL_QUERY=openrouter:deepseek/deepseek-v4.1-flash
FACKEL_MODEL_TRIAGE=openrouter:openai/gpt-6-luna
FACKEL_MODEL_JUDGE=openrouter:openai/gpt-6-luna
FACKEL_MODEL_REPORT=openrouter:deepseek/deepseek-v4-pro-0813
FACKEL_MODEL_REVIEW=openrouter:deepseek/deepseek-v4-pro-0813
```

**3. Check what each agent resolves to:**

```bash
fackel scan example.com --check-providers
```

This prints the provider, model and credential status of every agent, **then the scan
starts**: press `Ctrl-C` once the table looks right if you only wanted the check. The scan also aborts at start-up (exit code 2) when an agent resolves to a provider whose
credential is missing, instead of failing halfway through.

**Recommended models** (USD per 1M tokens in/out, checked 2026-12-13 against the OpenRouter
catalog; prices move, so verify before relying on them). Every model below was smoke-tested for
tool calling, and the judge for forced-tool structured output, under `data_collection: deny`:

| Agent(s) | Model | Price | Why |
|----------|-------|-------|-----|
| `osint`, `port_scan`, `vuln_scan`, `query` | `deepseek/deepseek-v4.1-flash` | 0.05 / 0.20 | Many tool-calling turns with large repeated context: cheapest reliable tool caller |
| `triage` | `openai/gpt-6-luna` | 0.10 / 0.50 | One call over all findings; severity judgement matters more than raw price |
| `judge` | `openai/gpt-6-luna` | 0.10 / 0.50 | Small structured call per phase; a different family from the collectors it grades. `gpt-oss-120b` is cheaper but ignored the forced tool call (0/3) |
| `report`, `review` | `deepseek/deepseek-v4-pro-0813` | 0.55 / 2.00 | Output-heavy prose; the one place to spend more |

**Choosing a different model.** Any model works if it supports **tool calling**, because every
ReAct agent depends on it (the `judge` additionally needs *forced* tool calls). Only the models
above were validated by the project; others are unverified. To trade cost for quality, upgrade
the agents in this order: `report`/`review`, then `triage`, then the collectors. Variant
suffixes such as `:free` or `:nitro` are part of the slug and are preserved.

**Privacy.** Scan data (targets, findings) is sensitive, so Fackel routes OpenRouter requests
with **`data_collection: deny`** (only upstream providers that do not store or train on prompts)
and **`require_parameters: true`** (only providers that honour tool definitions). Both are
tunable (see [OpenRouter tuning](#openrouter-tuning)); some models are unavailable under `deny`.

**Running in Docker.** Pass the same `.env` with `docker run --env-file .env`. Unlike
`python-dotenv`, Docker does not interpret the file: write `KEY=value` with **no quotes** and
**no inline `# comment`** after the value (Fackel strips a trailing ` # comment` as a safety net,
but keep comments on their own line).

**Troubleshooting**

| Symptom | Cause and fix |
|---------|---------------|
| `400 ... is not a valid model ID` | Typo in the slug, or a trailing comment/quote in the value (common with `docker --env-file`). Copy the slug from the model page. |
| `404 No endpoints found ... data policy` | No upstream provider for that model satisfies `data_collection: deny`. Pick another model, or relax `FACKEL_OPENROUTER_DATA_COLLECTION=allow` knowing prompts may be stored. |
| `404 ... Filter by Parameters` / no provider supports the request | `require_parameters` found no provider honouring tools for that model. Choose a model with tool-calling support. |
| Judge/evaluator fails or returns nothing | The model ignores forced tool calls. Use `openai/gpt-6-luna` for `FACKEL_MODEL_JUDGE`. |
| `temperature` is not supported | Add the slug fragment to `FACKEL_FIXED_TEMPERATURE_MODELS` (known models are handled automatically). |
| Exit code 2 at start-up, "missing credential" | `OPENROUTER_API_KEY` is not set in the environment of the process (or container). |

#### Other providers

**Custom OpenAI-compatible providers** (vLLM, LiteLLM, Groq, Together, DeepSeek, …) need no
code, only environment variables. The provider name comes from the variable name and is used
lower-cased as the prefix:

```bash
export FACKEL_PROVIDER_VLLM_BASE_URL=http://127.0.0.1:8000/v1   # required, defines "vllm"
export FACKEL_PROVIDER_VLLM_API_KEY=...                          # optional
export FACKEL_MODEL_VULN_SCAN=vllm:qwen2.5-72b-instruct
```

Built-in providers (`openai`, `ollama`, `copilot`, `openrouter`) cannot be shadowed this way;
other names (e.g. `groq`) are routed to the custom endpoint instead of LangChain's native one.

**Ollama** runs LLMs locally. Install [Ollama](https://ollama.ai), pull a model with tool support, then set:

```bash
export FACKEL_LLM_PROVIDER=ollama
export FACKEL_DEFAULT_MODEL=llama3.1
# Optional:
export FACKEL_OLLAMA_BASE_URL=http://localhost:11434
```

**GitHub Models API (Copilot)** provides access to models like GPT-4.1, Llama, Mistral, and more
through the [GitHub Models](https://github.com/marketplace/models) marketplace. Requires a
GitHub Personal Access Token:

```bash
export FACKEL_LLM_PROVIDER=copilot
export GITHUB_TOKEN=ghp_...
export FACKEL_DEFAULT_MODEL=openai/gpt-4.1
# Optional:
export FACKEL_COPILOT_API_BASE=https://models.github.ai/inference
```

The `copilot` provider uses the OpenAI-compatible endpoint at `models.github.ai` under the
hood. Model names follow the GitHub Models format (e.g. `openai/gpt-4.1`, `meta/llama-3.3-70b-instruct`).

> **⚠️ Important: Token limits on free tier.** The GitHub Models free tier enforces strict
> per-request token limits (8,000 input / 4,000 output for most models). Fackel's system
> prompts exceed these limits (~15K+ tokens). You must
> [opt in to paid usage](https://docs.github.com/en/billing/managing-billing-for-your-products/about-billing-for-github-models)
> to get production-grade rate limits. Without paid usage, requests will fail with
> `tokens_limit_reached` errors. Alternatively, use **OpenAI** or **Ollama** providers
> which do not have these restrictions.

**Model name prefix syntax:** Override the default provider per-model:

- `gpt-5-mini` — uses `FACKEL_LLM_PROVIDER` (default: OpenAI)
- `openai:gpt-5-mini` — force OpenAI
- `ollama:llama3.1` — force Ollama
- `copilot:openai/gpt-4o` — force GitHub Models API
- `openrouter:deepseek/deepseek-v4.1-flash` — force OpenRouter
- `<custom>:model` — a provider defined with `FACKEL_PROVIDER_<CUSTOM>_BASE_URL`

**Model compatibility.** Reasoning models that reject a custom `temperature` (OpenAI GPT-5 and
o-series, also through OpenRouter) automatically use their default instead. Structured output
(the judge) uses tool calling on OpenRouter because not every model honours `json_schema`.

Example:

```bash
export FACKEL_MODEL_OSINT=openai:gpt-4o-mini
export FACKEL_MODEL_REPORT=copilot:openai/gpt-4o
export FACKEL_MODEL_VULN_SCAN=ollama:qwen2.5
export FACKEL_MODEL_TRIAGE=openrouter:openai/gpt-6-luna
```

### Provider API keys

These enable specific tools. Tools with missing keys are automatically removed
from agents (see [Provider key gating](#provider-key-gating)).

| Variable | Provider | Tools Enabled | Required |
|----------|----------|---------------|----------|
| `SHODAN_API_KEY` | Shodan | `shodan_lookup` | No |
| `VIRUSTOTAL_API_KEY` | VirusTotal | `virustotal_subdomain_enum` | No |
| `CENSYS_API_ID` | Censys | `censys_lookup` | No |
| `CENSYS_API_SECRET` | Censys | `censys_lookup` | No |
| `SECURITYTRAILS_API_KEY` | SecurityTrails | `securitytrails_history` | No |
| `OTX_API_KEY` | AlienVault OTX | `otx_passive_dns` | No |
| `HIBP_API_KEY` | HaveIBeenPwned | `analyze_email` (breach data) | No |
| `EMAILREP_API_KEY` | EmailRep | `analyze_email` (reputation) | No |

**Censys** requires both `CENSYS_API_ID` and `CENSYS_API_SECRET` — if either is
missing, the tool is removed.

**HIBP and EmailRep** use graceful degradation — the `analyze_email` tool stays
available even without keys, but some data sources are skipped.

### Tool timeouts

Subprocess tools (nmap, nuclei, subfinder, etc.) honour per-tool timeout
overrides via `FACKEL_TIMEOUT_{TOOL_NAME}` (value in seconds). If no override
is set, the default from `get_tool_timeout()` (typically 180 s) is used.

| Variable | Tool | Default |
|----------|------|---------|
| `FACKEL_TIMEOUT_NMAP_PORT_SCAN` | nmap | 180 s |
| `FACKEL_TIMEOUT_NUCLEI_SCAN` | nuclei | 180 s |
| `FACKEL_TIMEOUT_SUBFINDER_ENUM` | subfinder | 180 s |
| `FACKEL_TIMEOUT_FEROXBUSTER_SCAN` | feroxbuster | 180 s |
| `FACKEL_TIMEOUT_KATANA_CRAWL` | katana | 180 s |
| `FACKEL_TIMEOUT_HTTPX_PROBE` | httpx | 180 s |
| `FACKEL_TIMEOUT_NAABU_SCAN` | naabu | 180 s |
| `FACKEL_TIMEOUT_WAFW00F` | wafw00f | 180 s |

### Operational settings

All settings below are managed by the centralized `Settings` dataclass in
`src/fackel/settings.py`.  Every field has a sensible default and can be
overridden via a `FACKEL_*` environment variable.

#### Scan orchestration

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_SCAN_TIMEOUT` | `3600` | Global scan timeout in seconds (SIGALRM on POSIX). Set to `0` to disable. Override per-run with `fackel scan --timeout <s>`. |
| `FACKEL_MAX_AGENT_ITERATIONS` | `50` | Maximum tool calls per agent phase. Set to `0` to disable the limit (also lifts LangGraph's recursion cap). |
| `FACKEL_MAX_PIVOTS` | `2` | Max entity-driven OSINT pivot passes (`0` disables the agentic pivot loop). |
| `FACKEL_BUDGET_WARNING_RATIO` | `0.8` | Fraction of budget at which agents receive a warning prompt. |
| `FACKEL_ENABLE_MAIGRET` | _(unset)_ | Opt in to the maigret / social-account OSINT specialist (semi-passive). Requires the `maigret` binary (`pipx install maigret`); disabled by default. |

#### Default LLM model

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_DEFAULT_MODEL` | `gpt-5-mini` | Fallback model when no per-agent `FACKEL_MODEL_{AGENT}` is set. |

#### LLM provider tuning

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_LLM_PROVIDER` | `openai` | Default LLM provider when model name has no prefix. Supported: `"openai"`, `"ollama"`, `"copilot"`, `"openrouter"`, or a custom provider name. |
| `FACKEL_OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server base URL. |
| `FACKEL_COPILOT_API_BASE` | `https://models.github.ai/inference` | GitHub Models API base URL. Only used when provider is `"copilot"`. |
| `GITHUB_TOKEN` | *(none)* | GitHub Personal Access Token. Required when provider is `"copilot"`. |
| `OPENROUTER_API_KEY` | *(none)* | OpenRouter API key. Required when any agent uses the `"openrouter"` provider. |
| `FACKEL_PROVIDER_<NAME>_BASE_URL` | *(none)* | Defines a custom OpenAI-compatible provider `<name>` (lower-cased prefix). |
| `FACKEL_PROVIDER_<NAME>_API_KEY` | *(none)* | Optional key for the custom provider `<name>`. |
| `FACKEL_FIXED_TEMPERATURE_MODELS` | *(empty)* | Comma-separated model-slug fragments that reject a custom `temperature`, on top of the built-in list (GPT-5+, o-series, Claude Opus 4.7+/Sonnet 5+/Haiku 5+). `build_llm` omits the parameter for them. |
| `FACKEL_LLM_REQUEST_TIMEOUT` | `120` | Per-request timeout for LLM calls (seconds). |
| `FACKEL_LLM_MAX_RETRIES` | `1` | Number of retries on transient LLM errors. |
| `FACKEL_LLM_RETRY_DELAY` | `5.0` | Initial delay between LLM retries (seconds). |

#### OpenRouter tuning

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_OPENROUTER_BASE_URL` | `https://openrouter.ai/api/v1` | OpenRouter API base URL (e.g. to go through a proxy). |
| `FACKEL_OPENROUTER_DATA_COLLECTION` | `deny` | `deny` only routes to upstream providers that do not store/train on prompts; `allow` lifts the restriction (more models available). |
| `FACKEL_OPENROUTER_REQUIRE_PARAMETERS` | `true` | Only route to providers that support every request parameter, notably `tools`. Set `false` to allow providers that silently ignore tools. |
| `FACKEL_OPENROUTER_PROVIDER_ORDER` | *(empty)* | Comma-separated upstream provider preference, e.g. `anthropic,openai`. |
| `FACKEL_OPENROUTER_APP_NAME` | `fackel` | Sent as `X-Title` for OpenRouter attribution. |
| `FACKEL_OPENROUTER_SITE_URL` | project repository | Sent as `HTTP-Referer` for OpenRouter attribution. |

#### Tool retry middleware

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_TOOL_RETRY_MAX_RETRIES` | `2` | Maximum retries in `ToolRetryMiddleware`. |
| `FACKEL_TOOL_RETRY_BACKOFF_FACTOR` | `2.0` | Exponential backoff multiplier. |
| `FACKEL_TOOL_RETRY_INITIAL_DELAY` | `1.0` | Initial delay before first retry (seconds). |

#### Subprocess execution

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_SUBPROCESS_TIMEOUT` | `180` | Default subprocess timeout in seconds (overridden by per-tool `FACKEL_TIMEOUT_*`). |
| `FACKEL_SUBPROCESS_MAX_OUTPUT` | `2097152` | Maximum bytes per stdout/stderr stream (~2 MiB). |

#### Output sanitizer

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_SANITIZER_MAX_BYTES` | `50000` | Maximum bytes of tool output before truncation. |

#### HTTP client

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_HTTP_RETRY_TOTAL` | `2` | Total retries for the shared HTTP session. |
| `FACKEL_HTTP_BACKOFF_FACTOR` | `1.0` | Backoff factor between HTTP retries. |

#### Circuit breaker

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_CIRCUIT_BREAKER_THRESHOLD` | `3` | Consecutive failures before the circuit opens. |
| `FACKEL_CIRCUIT_BREAKER_RESET_TIMEOUT` | `60` | Seconds before a half-open probe is attempted. |

#### Logging

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_LOG_FORMAT` | `text` | Log format: `"text"` for human-readable, `"json"` for structured. |

#### CLI presentation

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_NERD_FONT` | `true` | Render the terminal UI with [Nerd Font](https://www.nerdfonts.com/) glyphs (phase/status icons, pipeline stepper). Set to `false` (or `0`) when the terminal font lacks Nerd Font patches — the harness falls back to an alignment-safe ASCII glyph set. |

### Checkpointer

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_CHECKPOINT_DB` | `~/.fackel/checkpoints.db` | SQLite path for graph state persistence. Used by `SqliteSaver` to enable interrupt/resume. |

### Persistence (file-based JSONL store)

Scans persist to a file-based JSONL store — no database or extra service required.

| Variable | Default | Description |
|----------|---------|-------------|
| `FACKEL_DATA_DIR` | `~/.fackel/data` | Root directory for per-scan JSONL stores. Each scan owns a subdirectory with append-only `executions.jsonl`, `records.jsonl`, `timeline.jsonl`, and `edges.jsonl`. Read back by `fackel scans` / `diff` / `graph` / `ask`. |

### Observability — LangSmith tracing

LangChain auto-instruments all LLM calls, tool invocations, and agent steps when
these environment variables are set. No code changes required.

| Variable | Description | Required |
|----------|-------------|----------|
| `LANGSMITH_TRACING` | Set to `true` to enable tracing | Yes |
| `LANGSMITH_API_KEY` | LangSmith API key from [smith.langchain.com](https://smith.langchain.com) | Yes |
| `LANGSMITH_PROJECT` | Project name for trace grouping | No (defaults to `default`) |
| `LANGSMITH_ENDPOINT` | Custom LangSmith endpoint URL | No |

#### Quick start

```bash
export LANGSMITH_TRACING=true
export LANGSMITH_API_KEY=lsv2_pt_...
export LANGSMITH_PROJECT=fackel-prod

fackel scan example.com
```

All agent phases (OSINT, Port Scan, Vuln Scan, Triage, Report) appear as
hierarchical traces in the LangSmith dashboard, including:

- Token usage and latency per LLM call
- Tool inputs/outputs and execution time
- Middleware activity (retries, approval interrupts)
- Full message history per agent session

#### Self-hosted alternative

For self-hosted observability, LangSmith can be deployed on-premise via
the [LangSmith Self-Hosted](https://docs.smith.langchain.com/self_hosting)
guide.  Point ``LANGSMITH_ENDPOINT`` at your instance.

---

## CLI options

Running `fackel` with no command launches the **interactive harness** (equivalent
to `fackel repl`); see the [README](../README.md#interactive-harness-recommended)
for its slash commands. The options below apply to the one-shot `scan` command:

```
fackel scan <target> [OPTIONS]
```

| Argument / Option | Type | Default | Description |
|-------------------|------|---------|-------------|
| `target` | `str` (positional) | *(required)* | Domain or IP to scan |
| `--active-scan / --no-active-scan` | `bool` | `True` | Enable/disable active scanning phases (port scan, vuln scan) |
| `--output / -o` | `Path` | `reports/<target>_<timestamp>.md` | Report output file path |
| `--verbose / -v` | `bool` | `False` | Show LLM reasoning and detailed tool results |
| `--check-providers` | `bool` | `False` | Print provider API key status table before starting the scan |
| `--approve-tools` | `bool` | `False` | Require per-tool-call approval for active scanning tools (nmap, nuclei, etc.) |

### Active scan vs passive

| Mode | Phases | Description |
|------|--------|-------------|
| `--active-scan` *(default)* | OSINT → Approval → Port Scan → Vuln Scan → Triage → Report | Full pipeline. Requires operator approval before active scanning. |
| `--no-active-scan` | OSINT → Report | Passive only. No probe packets sent. No approval required. |

### Verbose mode

Standard mode shows tool calls and completion status. Verbose (`-v`) adds:

- **LLM reasoning** — the model's chain-of-thought, streamed into a dim *thinking* panel
- **Tool result previews** — truncated tool output alongside each completed call
- **Agent summaries** — full structured summaries from each phase

### Check providers

```bash
fackel scan example.com --check-providers --no-active-scan
```

Prints a table showing which provider API keys are configured and which tools
are disabled:

```
Provider           Status    Tools
───────────────────────────────────────
Shodan             ✓         shodan_lookup
VirusTotal         ✗         virustotal_subdomain_enum
Censys             ✗         censys_lookup
SecurityTrails     ✗         securitytrails_history
AlienVault OTX     ✗         otx_passive_dns
HaveIBeenPwned     ✗         analyze_email (graceful)
EmailRep           ✗         analyze_email (graceful)
```

---

## Provider key gating

Defined in `src/fackel/provider_keys.py`.

When an agent is built, `filter_tools()` partitions its toolkit:

1. **Available tools** — API key present (or not required)
2. **Skipped tools** — API key missing and `hard_fail=True`

Skipped tools are completely removed from the agent — the LLM never sees them
and cannot attempt to call them.

| Provider | Hard Fail | Behaviour When Missing |
|----------|-----------|----------------------|
| Shodan | Yes | `shodan_lookup` removed entirely |
| VirusTotal | Yes | `virustotal_subdomain_enum` removed |
| Censys | Yes | `censys_lookup` removed |
| SecurityTrails | Yes | `securitytrails_history` removed |
| AlienVault OTX | Yes | `otx_passive_dns` removed |
| HaveIBeenPwned | **No** | `analyze_email` stays; HIBP source silently skipped |
| EmailRep | **No** | `analyze_email` stays; EmailRep source silently skipped |

This prevents the LLM from wasting tool call iterations on tools that can only
return "API key not configured" errors.

---

## Persistence storage

No external service is needed. Scans are written to `FACKEL_DATA_DIR` (default
`~/.fackel/data`) as append-only JSONL files, one file per concept per scan. To relocate
the store (e.g. onto a mounted volume in Docker), set `FACKEL_DATA_DIR`:

```bash
FACKEL_DATA_DIR=/data/fackel fackel scan example.com
```

All containers should bind to `127.0.0.1` to prevent external access.

> **Observability** is handled by LangSmith (SaaS or self-hosted) — see
> [Observability — LangSmith tracing](#observability--langsmith-tracing) above.

---

## .env file

Fackel loads `.env` from the project root via `python-dotenv`. Example:

```bash
# Required
OPENAI_API_KEY=sk-...

# Model selection (optional)
FACKEL_MODEL_REPORT=gpt-4o
FACKEL_MODEL_JUDGE=gpt-4o

# LangSmith tracing (optional)
# LANGSMITH_TRACING=true
# LANGSMITH_API_KEY=lsv2_pt_...
# LANGSMITH_PROJECT=fackel

# Per-tool timeout overrides (optional, seconds)
# FACKEL_TIMEOUT_NMAP_PORT_SCAN=300
# FACKEL_TIMEOUT_NUCLEI_SCAN=600

# Provider API keys (optional)
SHODAN_API_KEY=...
VIRUSTOTAL_API_KEY=...
CENSYS_API_ID=...
CENSYS_API_SECRET=...
SECURITYTRAILS_API_KEY=...
OTX_API_KEY=...
HIBP_API_KEY=...
EMAILREP_API_KEY=...

# Checkpointer (optional)
# FACKEL_CHECKPOINT_DB=~/.fackel/checkpoints.db

# Persistence (optional)
# FACKEL_DATA_DIR=~/.fackel/data
```

---

## Python API configuration

When using Fackel programmatically, configuration is passed directly:

```python
from fackel.agents.orchestrator import run

# Active scan with custom approval callback
result = run("example.com", active_scan=True, approval_callback=my_callback)

# Passive scan (no approval needed)
result = run("example.com", active_scan=False)
```

Model and API key configuration still uses environment variables — set them
before calling `run()`.

```python
import os
os.environ["FACKEL_MODEL_REPORT"] = "gpt-4o"
os.environ["OPENAI_API_KEY"] = "sk-..."

from fackel.agents.orchestrator import run
result = run("example.com")
```

---

## Docker

A multi-stage `Dockerfile` is provided for containerised deployment. It
pre-installs every external tool (Go, Rust, Python, Ruby) at a **pinned
version**, takes the Python dependencies from `uv.lock`, bakes in the nuclei
templates (scans work offline) and runs as the non-root user `fackel`.

### Building

```bash
# Full image (all tools)
docker build -t fackel .

# Minimal image (core tools: nmap, whois, subfinder, naabu, nuclei, httpx, katana, dnsx)
docker build --build-arg INSTALL_MODE=minimal -t fackel:minimal .
```

A cold full build compiles Go and Rust tools and takes ~15 minutes.

### Verifying

`scripts/verify-image.py` executes every tool inside the image (not just
`which`), checks the ProjectDiscovery `httpx` is the one resolved, the nuclei
templates, the bundled wordlist and that the process is not root. CI runs it
for both modes (`.github/workflows/docker.yml`).

```bash
docker run --rm -v ./scripts:/scripts:ro --entrypoint python fackel \
  /scripts/verify-image.py --mode full      # or --mode minimal
```

### Running

```bash
# Run a scan (pass API keys via --env-file or -e)
docker run --rm --env-file .env fackel scan example.com

# With custom report output (the mounted directory must be writable by uid 10001)
docker run --rm --env-file .env -v ./reports:/app/reports fackel scan example.com -o /app/reports/scan.md

# Persist the checkpoint database and the finding store across runs
docker run --rm --env-file .env -v fackel-data:/data fackel scan example.com
```

The container runs as uid `10001` (`fackel`). Without root, nmap falls back to
a TCP connect scan (`-sT`); to allow SYN scans grant the capability instead of
running as root: `--cap-add NET_RAW`, or as a last resort `--user 0`.

### Volumes

| Mount point | Purpose |
|-------------|---------|
| `/data` | SQLite checkpoint database (`checkpoints.db`) and finding store (`store/`) |
| `/app/reports` | Generated scan reports |

### Build args

| Arg | Default | Description |
|-----|---------|-------------|
| `INSTALL_MODE` | `full` | `full` or `minimal` |
| `PYTHON_VERSION` | `3.12` | Python base image version |
| `GO_VERSION` | `1.27` | Go compiler used to build the Go tools |
| `RUST_VERSION` | `1.100` | Rust compiler used to build feroxbuster |
| `UV_VERSION` | `0.13.12` | `uv` used to install `uv.lock` |
| `<TOOL>_VERSION` / `<TOOL>_COMMIT` | pinned | One per tool (e.g. `NUCLEI_VERSION`, `TESTSSL_COMMIT`) |

To bump a tool, change its `ARG`, rebuild and run the verifier. Floating
references (`@latest`, `@master`) are rejected by `tests/tooling/test_docker_image.py`.
