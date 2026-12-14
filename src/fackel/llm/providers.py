"""LLM provider registry.

Each :class:`ProviderSpec` describes how to turn a ``provider:model`` pair into
the keyword arguments :func:`langchain.chat_models.init_chat_model` needs:
which LangChain integration to use, which environment variable carries the
credential, and any endpoint-specific wiring (base URL, headers, routing
preferences).

OpenAI-compatible gateways (GitHub Models, OpenRouter) reuse the ``openai``
LangChain integration pointed at a different ``base_url``, so no extra
dependency is needed and the OpenAI-specific middleware keeps working.

Adding a provider is one :class:`ProviderSpec` entry in :data:`_REGISTRY`.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fackel.settings import Settings, get_settings

KwargsBuilder = Callable[[Settings, str, int], dict[str, Any]]
"""``(settings, model_name, timeout_seconds) -> init_chat_model kwargs``."""

Validator = Callable[[Settings, str], None]
"""Raise ``ValueError`` with an actionable message when the setup is unusable."""


@dataclass(frozen=True, slots=True)
class ProviderSpec:
    """How to build a chat model for one provider."""

    name: str
    langchain_provider: str
    build_kwargs: KwargsBuilder
    api_key_env: str | None = None
    """Environment variable holding the credential (``None`` = no credential)."""
    strict_key: bool = False
    """Fail in :func:`check_ready` when the credential is missing.

    Non-strict providers (OpenAI) are left to their SDK, which already raises
    a clear error and may be configured through other means (e.g. a custom
    ``OPENAI_BASE_URL`` that needs no key)."""
    key_hint: str = ""
    validate: Validator | None = None

    def key_value(self) -> str:
        """Return the stripped credential from the environment (empty if unset)."""
        if not self.api_key_env:
            return ""
        return os.getenv(self.api_key_env, "").strip()

    def key_configured(self) -> bool:
        """Return ``True`` when no credential is needed or it is set."""
        return not self.api_key_env or bool(self.key_value())

    def check_ready(self, settings: Settings, model_name: str) -> None:
        """Raise ``ValueError`` when this provider cannot serve *model_name*."""
        if self.strict_key and not self.key_configured():
            raise ValueError(
                f"{self.api_key_env} environment variable is required when using the "
                f"'{self.name}' provider. {self.key_hint}".rstrip()
            )
        if self.validate is not None:
            self.validate(settings, model_name)


# ---------------------------------------------------------------------------
# Per-provider kwargs
# ---------------------------------------------------------------------------


def _openai_kwargs(_s: Settings, _model: str, timeout: int) -> dict[str, Any]:
    return {"request_timeout": timeout}


def _ollama_kwargs(s: Settings, _model: str, timeout: int) -> dict[str, Any]:
    return {"base_url": s.ollama_base_url, "client_kwargs": {"timeout": timeout}}


def _copilot_kwargs(s: Settings, _model: str, timeout: int) -> dict[str, Any]:
    return {
        "base_url": s.copilot_api_base,
        "api_key": os.getenv("GITHUB_TOKEN", "").strip(),
        "request_timeout": timeout,
    }


def _openrouter_routing(s: Settings) -> dict[str, Any]:
    """Build the OpenRouter ``provider`` routing preferences from settings."""
    routing: dict[str, Any] = {
        "data_collection": "allow" if s.openrouter_data_collection == "allow" else "deny",
        "require_parameters": s.openrouter_require_parameters,
    }
    order = [p.strip() for p in s.openrouter_provider_order.split(",") if p.strip()]
    if order:
        routing["order"] = order
    return routing


def _openrouter_kwargs(s: Settings, _model: str, timeout: int) -> dict[str, Any]:
    headers: dict[str, str] = {}
    if s.openrouter_site_url:
        headers["HTTP-Referer"] = s.openrouter_site_url
    if s.openrouter_app_name:
        headers["X-Title"] = s.openrouter_app_name
    return {
        "base_url": s.openrouter_base_url,
        "api_key": os.getenv("OPENROUTER_API_KEY", "").strip(),
        "request_timeout": timeout,
        "default_headers": headers,
        "extra_body": {"provider": _openrouter_routing(s)},
        # LangChain adds ``parallel_tool_calls=False`` to structured-output
        # requests; with ``require_parameters`` routing that filters out every
        # upstream provider that does not declare the parameter (e.g. gpt-oss).
        "disabled_params": {"parallel_tool_calls": None},
    }


def _native_kwargs(_s: Settings, _model: str, timeout: int) -> dict[str, Any]:
    return {"request_timeout": timeout}


# ---------------------------------------------------------------------------
# GitHub Models (copilot) endpoint limits
# ---------------------------------------------------------------------------

_COPILOT_SMALL_CONTEXT_MODELS: frozenset[str] = frozenset(
    {
        "openai/gpt-5",
        "openai/o1",
        "openai/o1-mini",
        "openai/o1-preview",
    }
)
"""GitHub Models endpoint variants known to enforce a tight (~4K)
per-request input cap that even Fackel's compact prompts cannot fit into.
Listed here so the build can fail fast with a clear remediation message
instead of bubbling an opaque HTTP 413."""

_COPILOT_FREE_TIER_REQUEST_BUDGET_TOKENS = 8000
"""GitHub Models free tier caps every model at this many tokens per request.
Fackel's full-profile prompts measure ~13K tokens; the compact profile fits
within this budget."""


def _validate_copilot(s: Settings, model_name: str) -> None:
    if model_name in _COPILOT_SMALL_CONTEXT_MODELS:
        raise ValueError(
            f"Model '{model_name}' on the GitHub Models ('copilot') endpoint "
            "enforces a ~4K-token request cap that Fackel's agent prompts "
            "cannot fit into, even on the compact prompt profile. Switch "
            "FACKEL_DEFAULT_MODEL (or the relevant FACKEL_MODEL_<AGENT>) "
            "to a larger model — e.g. 'openai/gpt-4.1' or 'openai/gpt-4o' "
            "— and ensure FACKEL_PROMPT_PROFILE=compact."
        )
    if s.prompt_profile != "compact":
        raise ValueError(
            "The GitHub Models ('copilot') endpoint enforces an "
            f"{_COPILOT_FREE_TIER_REQUEST_BUDGET_TOKENS}-token request cap "
            "on its free tier (every model). Fackel's full-profile prompts "
            "measure ~13K tokens and will return HTTP 413. Set "
            "FACKEL_PROMPT_PROFILE=compact, or switch FACKEL_LLM_PROVIDER "
            "to a provider without that cap (e.g. 'openai' with "
            "OPENAI_API_KEY, or 'openrouter' with OPENROUTER_API_KEY)."
        )


def _validate_openrouter(s: Settings, _model: str) -> None:
    if s.openrouter_data_collection not in {"allow", "deny"}:
        raise ValueError(
            "FACKEL_OPENROUTER_DATA_COLLECTION must be 'allow' or 'deny', "
            f"got {s.openrouter_data_collection!r}."
        )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

_REGISTRY: dict[str, ProviderSpec] = {
    spec.name: spec
    for spec in (
        ProviderSpec(
            name="openai",
            langchain_provider="openai",
            build_kwargs=_openai_kwargs,
            api_key_env="OPENAI_API_KEY",
        ),
        ProviderSpec(
            name="ollama",
            langchain_provider="ollama",
            build_kwargs=_ollama_kwargs,
        ),
        ProviderSpec(
            name="copilot",
            langchain_provider="openai",
            build_kwargs=_copilot_kwargs,
            api_key_env="GITHUB_TOKEN",
            strict_key=True,
            key_hint="Set it to a GitHub Personal Access Token.",
            validate=_validate_copilot,
        ),
        ProviderSpec(
            name="openrouter",
            langchain_provider="openai",
            build_kwargs=_openrouter_kwargs,
            api_key_env="OPENROUTER_API_KEY",
            strict_key=True,
            key_hint="Create one at https://openrouter.ai/keys.",
            validate=_validate_openrouter,
        ),
    )
}


_CUSTOM_BASE_URL_ENV = re.compile(r"^FACKEL_PROVIDER_([A-Z0-9_]+)_BASE_URL$")


def custom_provider_names() -> frozenset[str]:
    """Return the names of user-defined OpenAI-compatible providers.

    A provider ``<name>`` is defined purely through the environment::

        FACKEL_PROVIDER_<NAME>_BASE_URL=http://localhost:8000/v1   # required
        FACKEL_PROVIDER_<NAME>_API_KEY=...                         # optional

    and used as ``<name>:model`` (the name is lower-cased).  Works for vLLM,
    LiteLLM, Groq, Together, DeepSeek and any other OpenAI-compatible endpoint.
    """
    names: set[str] = set()
    for key, value in os.environ.items():
        match = _CUSTOM_BASE_URL_ENV.match(key)
        if match and value.strip():
            names.add(match.group(1).lower())
    return frozenset(names)


def _custom_spec(name: str) -> ProviderSpec:
    prefix = f"FACKEL_PROVIDER_{name.upper()}"
    base_env = f"{prefix}_BASE_URL"
    key_env = f"{prefix}_API_KEY"

    def _kwargs(_s: Settings, _model: str, timeout: int) -> dict[str, Any]:
        return {
            "base_url": os.getenv(base_env, "").strip(),
            # ChatOpenAI refuses to start without a key; self-hosted
            # endpoints that need none accept any placeholder.
            "api_key": os.getenv(key_env, "").strip() or "not-needed",
            "request_timeout": timeout,
        }

    return ProviderSpec(
        name=name,
        langchain_provider="openai",
        build_kwargs=_kwargs,
        api_key_env=key_env,
    )


def get_provider(name: str) -> ProviderSpec:
    """Return the :class:`ProviderSpec` for *name*.

    Resolution order: built-in registry, user-defined provider
    (``FACKEL_PROVIDER_<NAME>_BASE_URL``), then a generic native spec that
    hands the request timeout to the LangChain integration and lets it read
    its own credentials (e.g. ``anthropic``, ``bedrock``).
    """
    spec = _REGISTRY.get(name)
    if spec is not None:
        return spec
    if name in custom_provider_names():
        return _custom_spec(name)
    return ProviderSpec(name=name, langchain_provider=name, build_kwargs=_native_kwargs)


def uses_openrouter(model: Any) -> bool:
    """Return ``True`` when *model* is a chat model pointed at OpenRouter.

    OpenRouter models are ``ChatOpenAI`` instances, so the class name alone
    cannot tell them apart from OpenAI proper.
    """
    base = getattr(model, "openai_api_base", None)
    if not isinstance(base, str):
        return False
    return base.rstrip("/") == get_settings().openrouter_base_url.rstrip("/")


# ---------------------------------------------------------------------------
# Model capabilities
# ---------------------------------------------------------------------------

_FIXED_TEMPERATURE_MODEL = re.compile(
    r"^(?:"
    r"gpt-(?:[5-9]|\d{2,})(?!-chat)"  # GPT-5 and later (not the *-chat variants)
    r"|o\d"  # o1, o3, o4-mini, ...
    r"|claude-(?:opus-(?:4\.(?:[7-9]|\d{2,})|[5-9])|sonnet-[5-9]|haiku-[5-9]|fable|mythos)"
    r")"
)


def supports_temperature(model_name: str) -> bool:
    """Return ``False`` for models that reject a custom ``temperature``.

    OpenAI's GPT-5+ / o-series and recent Anthropic models (Opus 4.7+, Sonnet 5+,
    Haiku 5+) only accept the default temperature; anything else is an HTTP 400
    (or, on OpenRouter with ``require_parameters``, "no endpoints found").  The
    check looks at the last path segment so gateway slugs such as
    ``openai/gpt-5-mini`` match too.

    Model catalogues move faster than this list: extra slug fragments can be
    added with ``FACKEL_FIXED_TEMPERATURE_MODELS`` (comma-separated).
    """
    slug = model_name.rsplit("/", 1)[-1].lower()
    if _FIXED_TEMPERATURE_MODEL.match(slug):
        return False
    extra = [p.strip().lower() for p in get_settings().fixed_temperature_models.split(",")]
    return not any(fragment and fragment in slug for fragment in extra)


def structured_output(llm: Any, schema: Any) -> Any:
    """Return *llm* bound to emit *schema* in the most portable way.

    ``json_schema`` response formats are not honoured by every model behind
    OpenRouter, whereas tool calling is (and is already required for agents),
    so OpenRouter models use ``function_calling``.
    """
    if uses_openrouter(llm):
        return llm.with_structured_output(schema, method="function_calling")
    return llm.with_structured_output(schema)
