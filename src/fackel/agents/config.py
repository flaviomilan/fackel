"""Centralized model configuration and middleware for all agents.

Each agent reads from ``FACKEL_MODEL_{AGENT}`` env-var, defaulting to
``gpt-5-mini``.  One place to change, one convention to remember.

Middleware stack (applied to every ReAct agent):

- **ParallelToolCalls** — enables ``parallel_tool_calls`` so the LLM can
  batch independent tool calls in a single response.
- **ToolOutputSanitizer** — strips prompt-injection patterns and enforces
  size limits on tool results before they are persisted to agent state.
- **ToolRetryMiddleware** — retries transient network-level tool failures
  (``ConnectionError``, ``TimeoutError``) with exponential backoff and
  jitter, avoiding premature agent failure from transient errors.
- **HumanInTheLoopMiddleware** *(opt-in)* — interrupts before active
  scanning tools (nmap, nuclei, etc.) for per-tool-call human approval.
  Enabled by passing ``approve_tools=True`` to :func:`default_middleware`.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, cast

from langchain.agents import create_agent
from langchain.agents.middleware import (
    ClearToolUsesEdit,
    ContextEditingMiddleware,
    HumanInTheLoopMiddleware,
    ToolRetryMiddleware,
)
from langchain.agents.middleware.types import (
    AgentMiddleware,
    ModelRequest,
    ModelResponse,
    ToolCallRequest,
)
from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import ToolMessage
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph.state import CompiledStateGraph

from fackel.llm.providers import (
    custom_provider_names,
    get_provider,
    supports_temperature,
    uses_openrouter,
)
from fackel.prompts import compose_prompt
from fackel.provider_keys import filter_tools
from fackel.settings import get_settings, getenv_clean
from fackel.tooling import available_binaries
from fackel.tooling.output_sanitizer import sanitize_tool_output

logger = logging.getLogger(__name__)

_RETRYABLE_ERRORS: tuple[type[Exception], ...] = (
    ConnectionError,
    TimeoutError,
)

ACTIVE_SCAN_TOOLS: frozenset[str] = frozenset(
    {
        "naabu_scan",
        "nmap_port_scan",
        "nuclei_scan",
        "dalfox_scan",
        "wpscan_scan",
        "corsy_scan",
        "feroxbuster_scan",
        "katana_crawl",
        "testssl_scan",
        "sqlmap_scan",
        "ssrf_detect",
        "open_redirect_scan",
        "ssti_scan",
        "ffuf_scan",
        "wafw00f_detect",
        "s3scanner_scan",
        "graphql_scan",
        "httpx_scan",
        "extract_webpage_content",
        "security_headers_audit",
    }
)


def _supports_parallel_tool_calls(model: Any) -> bool:
    """Return True when *model* is an OpenAI chat model (incl. Azure).

    Uses class name string check to avoid hard-coupling to imports and to handle
    subclasses (e.g. AzureChatOpenAI) without explicit isinstance checks.

    OpenRouter is excluded: its models are ``ChatOpenAI`` instances too, but
    with ``require_parameters`` routing an explicit ``parallel_tool_calls``
    would filter out upstream providers that do not declare it.  The upstream
    default already allows parallel calls, so omitting the flag loses nothing.
    """
    cls_name = type(model).__name__
    if cls_name not in {"ChatOpenAI", "AzureChatOpenAI"}:
        return False
    return not uses_openrouter(model)


def get_model(agent_name: str) -> str:
    """Return the LLM model name for *agent_name*.

    Looks up ``FACKEL_MODEL_{AGENT_NAME}`` (upper-cased) in the
    environment, falling back to :data:`_DEFAULT_MODEL`.
    """
    env_var = f"FACKEL_MODEL_{agent_name.upper()}"
    return getenv_clean(env_var) or get_settings().default_model


_KNOWN_PROVIDERS: frozenset[str] = frozenset(
    {
        "anthropic",
        "azure_openai",
        "bedrock",
        "cohere",
        "copilot",
        "deepseek",
        "fireworks",
        "google_genai",
        "google_vertexai",
        "groq",
        "huggingface",
        "mistralai",
        "nvidia",
        "ollama",
        "openai",
        "openrouter",
        "together",
        "xai",
    }
)


def _split_provider_model(model: str, default_provider: str) -> tuple[str, str]:
    """Return ``(provider, model_name)``.

    Accepts ``"openai:gpt-4o-mini"`` or plain ``"gpt-4o-mini"``.
    Ollama tag syntax (``"qwen2.5:7b"``) is **not** treated as a provider
    prefix — the colon is only split when the left side is a known provider
    (built-in or user-defined via ``FACKEL_PROVIDER_<NAME>_BASE_URL``).
    """
    if ":" in model:
        candidate, _, rest = model.partition(":")
        candidate = candidate.strip().lower()
        if candidate in _KNOWN_PROVIDERS or candidate in custom_provider_names():
            return candidate, rest.strip()
    return default_provider, model


def build_llm(
    agent_name: str,
    *,
    model_name: str | None = None,
    temperature: float | None = None,
    request_timeout: int | None = None,
) -> BaseChatModel:
    """Build a chat model with standard configuration.

    Centralises model selection, timeout, and LangSmith tracing in one
    place so agents stay DRY.  When ``LANGCHAIN_TRACING_V2=true`` and
    ``LANGCHAIN_API_KEY`` are set, LangChain automatically traces all
    LLM calls to LangSmith — no explicit callback required.

    Provider selection: the resolved model name may carry a ``provider:model``
    prefix (e.g. ``"ollama:llama3.1"`` or ``"openai:gpt-4o-mini"``).  When no
    prefix is present, :attr:`~fackel.settings.Settings.llm_provider` is used
    as the fallback provider.

    Parameters
    ----------
    agent_name:
        Logical name used to resolve ``FACKEL_MODEL_{AGENT}`` env-var.
    model_name:
        Explicit model override (may include a ``provider:`` prefix); bypasses
        env-var lookup.
    temperature:
        Sampling temperature.  ``None`` leaves the provider default.  Models
        that reject a custom value (OpenAI GPT-5 / o-series, also via
        gateways) silently use their default instead.
    request_timeout:
        Per-request timeout in seconds (default :attr:`~fackel.settings.Settings.llm_request_timeout`).
    """
    s = get_settings()
    raw = model_name or get_model(agent_name)
    provider, name = _split_provider_model(raw, s.llm_provider)
    timeout = request_timeout or s.llm_request_timeout

    spec = get_provider(provider)
    spec.check_ready(s, name)

    kwargs: dict[str, Any] = {}
    if temperature is not None and supports_temperature(name):
        kwargs["temperature"] = temperature
    kwargs.update(spec.build_kwargs(s, name, timeout))

    return cast(
        BaseChatModel,
        init_chat_model(name, model_provider=spec.langchain_provider, **kwargs),
    )


LLM_AGENTS: tuple[str, ...] = (
    "osint",
    "port_scan",
    "vuln_scan",
    "triage",
    "report",
    "judge",
    "review",
    "query",
)
"""Logical agent names that resolve a model through :func:`get_model`."""


@dataclass(frozen=True, slots=True)
class LlmAgentSetup:
    """Resolved LLM configuration of one agent, for preflight and display."""

    agent: str
    provider: str
    model: str
    api_key_env: str | None
    key_configured: bool
    error: str | None
    """Actionable message when :func:`build_llm` would refuse this setup."""


def describe_llm_setup(agents: Sequence[str] = LLM_AGENTS) -> list[LlmAgentSetup]:
    """Resolve provider, model and credential status for each agent.

    Mirrors :func:`build_llm` without constructing a client, so a misconfigured
    provider (missing key, unsupported endpoint) is reported before the scan
    starts instead of failing mid-run.
    """
    s = get_settings()
    setups: list[LlmAgentSetup] = []
    for agent in agents:
        provider, name = _split_provider_model(get_model(agent), s.llm_provider)
        spec = get_provider(provider)
        error: str | None = None
        try:
            spec.check_ready(s, name)
        except ValueError as exc:
            error = str(exc)
        setups.append(
            LlmAgentSetup(
                agent=agent,
                provider=provider,
                model=name,
                api_key_env=spec.api_key_env,
                key_configured=spec.key_configured(),
                error=error,
            )
        )
    return setups


def default_middleware(
    *,
    approve_tools: bool = False,
) -> list[AgentMiddleware]:
    """Return the standard middleware stack for ReAct agents.

    All ReAct agents share the same middleware to keep behaviour consistent:

    1. ``ParallelToolCalls`` — batches independent tool calls.
    2. ``ToolOutputSanitizer`` — sanitises each tool result (size limit,
       control-char stripping, prompt-injection redaction) before it is
       persisted to agent state and re-read by the model.
    3. ``ToolRetryMiddleware`` — retries transient network errors with
       exponential backoff (max 2 retries, 1 s initial delay, 2x factor).
       Only ``ConnectionError`` and ``TimeoutError`` are retried; other
       ``OSError`` variants (``FileNotFoundError``, ``PermissionError``,
       disk-full) must fail fast rather than waste retries.
    4. ``ContextEditingMiddleware`` *(compact profile only)* — clears
       older tool results when the accumulated context approaches the
       8K-token cap of the GitHub Models free tier.
    5. ``HumanInTheLoopMiddleware`` *(opt-in)* — when *approve_tools* is
       ``True``, interrupts before each active scanning tool call so the
       operator can approve, edit, or reject it.

    Parameters
    ----------
    approve_tools:
        Enable per-tool-call human approval for active scanning tools.
        Requires a checkpointer on the agent graph to support interrupts.
    """
    s = get_settings()
    mw: list[AgentMiddleware] = [
        ParallelToolCalls(),
        ToolOutputSanitizer(),
        ToolRetryMiddleware(
            max_retries=s.tool_retry_max_retries,
            retry_on=_RETRYABLE_ERRORS,
            backoff_factor=s.tool_retry_backoff_factor,
            initial_delay=s.tool_retry_initial_delay,
            on_failure="continue",
        ),
    ]
    if s.prompt_profile == "compact":
        mw.append(
            ContextEditingMiddleware(
                edits=[
                    ClearToolUsesEdit(
                        trigger=5500,
                        clear_at_least=1500,
                        keep=3,
                        clear_tool_inputs=True,
                        placeholder="[older tool result cleared to fit context window]",
                    )
                ],
                token_count_method="approximate",  # noqa: S106 — not a secret
            )
        )
    if approve_tools:
        mw.append(
            HumanInTheLoopMiddleware(
                interrupt_on=dict.fromkeys(ACTIVE_SCAN_TOOLS, True),
            )
        )
    return mw


def build_react_agent(
    phase: str,
    tools: Sequence[Any],
    *extras: str,
    name: str | None = None,
    approve_tools: bool = False,
    model_name: str | None = None,
    require_tools: bool = False,
    log_skips: bool = True,
) -> CompiledStateGraph | None:  # type: ignore[type-arg]
    """Build a compiled ReAct agent — the shared builder for every phase.

    Absorbs the per-builder incantation: API-key / binary gating (with the
    standard skip-logging), model construction, the shared middleware stack,
    and the checkpointer that per-tool HITL approval requires.

    Parameters
    ----------
    phase:
        Logical phase name — used to resolve the model (``FACKEL_MODEL_{PHASE}``)
        and the skill prompt (``compose_prompt(phase, *extras)``).
    tools:
        Candidate tools; those whose API key or binary is unavailable are dropped.
    extras:
        Supplementary prompt sections appended to the skill prompt.
    name:
        Agent name (defaults to *phase*). Specialists pass ``f"{phase}_{focus}"``.
    approve_tools:
        Enable per-tool HITL approval (adds the middleware + a ``MemorySaver``).
    require_tools:
        When ``True``, return ``None`` if no tool survived gating (specialist path).
    log_skips:
        Emit an ``info`` log for each gated-out tool (monolithic/port-scan path).
    """
    available, skipped = filter_tools(list(tools))
    available, missing_bins = available_binaries(available)
    if log_skips:
        for tool_name, provider, _vars in skipped:
            logger.info("%s: skipping tool %s (%s key not configured)", phase, tool_name, provider)
        for tool_name, binary in missing_bins:
            logger.info("%s: skipping tool %s (binary %s not in PATH)", phase, tool_name, binary)
    if require_tools and not available:
        return None
    llm = build_llm(phase, model_name=model_name)
    return create_agent(
        llm,
        available,
        system_prompt=compose_prompt(phase, *extras),
        middleware=default_middleware(approve_tools=approve_tools),
        checkpointer=MemorySaver() if approve_tools else None,
        name=name or phase,
    )


class ParallelToolCalls(AgentMiddleware):
    """Middleware that enables ``parallel_tool_calls`` on OpenAI LLM requests.

    When the OpenAI API receives ``parallel_tool_calls=True`` it may return
    several tool calls in a single response, which LangGraph's ToolNode
    executes concurrently via a thread-pool.  This dramatically reduces
    wall-clock time for agents that have many independent tools to call in
    each batch.

    No-op for non-OpenAI providers (e.g. Ollama, Anthropic).

    The flag is only set when the request actually carries tools: the OpenAI
    API rejects ``parallel_tool_calls`` with a 400 error when no ``tools`` are
    present (e.g. a tool-free reasoning or summarisation turn).
    """

    def wrap_model_call(
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], ModelResponse[Any]],
    ) -> ModelResponse[Any]:
        if request.tools and _supports_parallel_tool_calls(request.model):
            request.model_settings.setdefault("parallel_tool_calls", True)
        return handler(request)

    async def awrap_model_call(  # type: ignore[override]
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], ModelResponse[Any]],
    ) -> ModelResponse[Any]:
        if request.tools and _supports_parallel_tool_calls(request.model):
            request.model_settings.setdefault("parallel_tool_calls", True)
        return await handler(request)  # type: ignore[misc,no-any-return]


class ToolOutputSanitizer(AgentMiddleware):
    """Sanitise tool outputs before they are persisted to agent state.

    External services and scanned targets can return adversarial content
    designed to manipulate the LLM once it lands in the message history as a
    tool observation.  This middleware wraps every tool call and runs the
    resulting ``ToolMessage`` through :func:`sanitize_tool_output` (size
    limit, control-character stripping, prompt-injection pattern redaction)
    **before** it is checkpointed and re-read by the model on the next turn.

    Unlike the orchestrator's streaming observer — which only sanitises its
    local display copy — this middleware mutates the message that actually
    reaches the LLM.  Error results (``status == "error"``) and non-string
    payloads (e.g. ``Command``) are passed through untouched.
    """

    def _sanitize(self, result: ToolMessage | Any) -> ToolMessage | Any:
        if not isinstance(result, ToolMessage):
            return result
        if getattr(result, "status", None) == "error":
            return result
        if not isinstance(result.content, str):
            return result
        clean = sanitize_tool_output(result.content, tool_name=result.name or "")
        if clean != result.content:
            return result.model_copy(update={"content": clean})
        return result

    def wrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], ToolMessage | Any],
    ) -> ToolMessage | Any:
        return self._sanitize(handler(request))

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Any],
    ) -> ToolMessage | Any:
        return self._sanitize(await handler(request))
