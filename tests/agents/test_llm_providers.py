"""Tests for the LLM provider registry and OpenRouter integration."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from fackel import settings as settings_mod
from fackel.agents.config import (
    LLM_AGENTS,
    ParallelToolCalls,
    _split_provider_model,
    _supports_parallel_tool_calls,
    build_llm,
    describe_llm_setup,
)
from fackel.llm.content import content_to_text
from fackel.llm.providers import (
    custom_provider_names,
    get_provider,
    structured_output,
    supports_temperature,
    uses_openrouter,
)

_OPENROUTER_ENV = (
    "FACKEL_OPENROUTER_BASE_URL",
    "FACKEL_OPENROUTER_APP_NAME",
    "FACKEL_OPENROUTER_SITE_URL",
    "FACKEL_OPENROUTER_DATA_COLLECTION",
    "FACKEL_OPENROUTER_REQUIRE_PARAMETERS",
    "FACKEL_OPENROUTER_PROVIDER_ORDER",
    "FACKEL_LLM_PROVIDER",
    "FACKEL_DEFAULT_MODEL",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """Start every test from a known env and reload settings around it."""
    for var in _OPENROUTER_ENV:
        monkeypatch.delenv(var, raising=False)
    for agent in LLM_AGENTS:
        monkeypatch.delenv(f"FACKEL_MODEL_{agent.upper()}", raising=False)
    settings_mod._reset_settings()
    yield
    settings_mod._reset_settings()


@pytest.fixture()
def openrouter_key(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-key-1234")


class TestSplitProviderModel:
    def test_openrouter_prefix(self):
        assert _split_provider_model("openrouter:anthropic/claude-sonnet-4.5", "openai") == (
            "openrouter",
            "anthropic/claude-sonnet-4.5",
        )

    def test_openrouter_variant_suffix_is_preserved(self):
        """``:free`` / ``:nitro`` suffixes belong to the model slug."""
        assert _split_provider_model("openrouter:meta-llama/llama-3.3-70b-instruct:free", "x") == (
            "openrouter",
            "meta-llama/llama-3.3-70b-instruct:free",
        )

    def test_unprefixed_slug_with_variant_uses_default_provider(self):
        assert _split_provider_model("deepseek/deepseek-r1:free", "openrouter") == (
            "openrouter",
            "deepseek/deepseek-r1:free",
        )


class TestBuildLLMOpenRouter:
    @patch("fackel.agents.config.init_chat_model")
    def test_routes_through_openai_integration_with_openrouter_endpoint(
        self, mock_init, openrouter_key
    ):
        build_llm("triage", model_name="openrouter:anthropic/claude-sonnet-4.5")

        args, kwargs = mock_init.call_args
        assert args[0] == "anthropic/claude-sonnet-4.5"
        assert kwargs["model_provider"] == "openai"
        assert kwargs["base_url"] == "https://openrouter.ai/api/v1"
        assert kwargs["api_key"] == "sk-or-test-key-1234"
        assert kwargs["request_timeout"] == 120

    @patch("fackel.agents.config.init_chat_model")
    def test_sends_attribution_headers(self, mock_init, openrouter_key):
        build_llm("triage", model_name="openrouter:openai/gpt-4o")

        headers = mock_init.call_args.kwargs["default_headers"]
        assert headers["X-Title"] == "fackel"
        assert headers["HTTP-Referer"] == "https://github.com/flaviomilan/fackel"

    @patch("fackel.agents.config.init_chat_model")
    def test_attribution_headers_can_be_overridden_or_dropped(
        self, mock_init, openrouter_key, monkeypatch
    ):
        monkeypatch.setenv("FACKEL_OPENROUTER_APP_NAME", "acme-scanner")
        monkeypatch.setenv("FACKEL_OPENROUTER_SITE_URL", "https://example.com")
        settings_mod._reset_settings()
        build_llm("triage", model_name="openrouter:openai/gpt-4o")
        headers = mock_init.call_args.kwargs["default_headers"]
        assert headers == {"HTTP-Referer": "https://example.com", "X-Title": "acme-scanner"}

    @patch("fackel.agents.config.init_chat_model")
    def test_privacy_first_routing_defaults(self, mock_init, openrouter_key):
        build_llm("triage", model_name="openrouter:openai/gpt-4o")

        routing = mock_init.call_args.kwargs["extra_body"]["provider"]
        assert routing == {"data_collection": "deny", "require_parameters": True}

    @patch("fackel.agents.config.init_chat_model")
    def test_parallel_tool_calls_param_is_disabled(self, mock_init, openrouter_key):
        """Keeps LangChain from sending a parameter that ``require_parameters`` would reject."""
        build_llm("judge", model_name="openrouter:openai/gpt-oss-120b")
        assert mock_init.call_args.kwargs["disabled_params"] == {"parallel_tool_calls": None}

    def test_structured_output_binding_omits_parallel_tool_calls(self, openrouter_key):
        from pydantic import BaseModel

        class Verdict(BaseModel):
            ok: bool

        llm = build_llm("judge", model_name="openrouter:openai/gpt-oss-120b")
        bound = structured_output(llm, Verdict)
        assert "parallel_tool_calls" not in bound.first.kwargs

    @patch("fackel.agents.config.init_chat_model")
    def test_routing_is_configurable(self, mock_init, openrouter_key, monkeypatch):
        monkeypatch.setenv("FACKEL_OPENROUTER_DATA_COLLECTION", "allow")
        monkeypatch.setenv("FACKEL_OPENROUTER_REQUIRE_PARAMETERS", "false")
        monkeypatch.setenv("FACKEL_OPENROUTER_PROVIDER_ORDER", "anthropic, openai ,")
        settings_mod._reset_settings()
        build_llm("triage", model_name="openrouter:openai/gpt-4o")

        routing = mock_init.call_args.kwargs["extra_body"]["provider"]
        assert routing == {
            "data_collection": "allow",
            "require_parameters": False,
            "order": ["anthropic", "openai"],
        }

    @patch("fackel.agents.config.init_chat_model")
    def test_custom_base_url(self, mock_init, openrouter_key, monkeypatch):
        monkeypatch.setenv("FACKEL_OPENROUTER_BASE_URL", "https://gateway.test/v1")
        settings_mod._reset_settings()
        build_llm("triage", model_name="openrouter:openai/gpt-4o")
        assert mock_init.call_args.kwargs["base_url"] == "https://gateway.test/v1"

    @patch("fackel.agents.config.init_chat_model")
    def test_temperature_and_timeout_pass_through(self, mock_init, openrouter_key):
        build_llm(
            "judge", model_name="openrouter:openai/gpt-4o", temperature=0.2, request_timeout=30
        )
        kwargs = mock_init.call_args.kwargs
        assert kwargs["temperature"] == 0.2
        assert kwargs["request_timeout"] == 30

    @patch("fackel.agents.config.init_chat_model")
    def test_default_provider_env_routes_unprefixed_model(
        self, mock_init, openrouter_key, monkeypatch
    ):
        monkeypatch.setenv("FACKEL_LLM_PROVIDER", "openrouter")
        settings_mod._reset_settings()
        build_llm("triage", model_name="google/gemini-2.5-pro")
        args, kwargs = mock_init.call_args
        assert args[0] == "google/gemini-2.5-pro"
        assert kwargs["base_url"] == "https://openrouter.ai/api/v1"

    @patch("fackel.agents.config.init_chat_model")
    def test_per_agent_env_mixes_providers(self, mock_init, openrouter_key, monkeypatch):
        monkeypatch.setenv("FACKEL_MODEL_TRIAGE", "openrouter:anthropic/claude-sonnet-4.5")
        monkeypatch.setenv("FACKEL_MODEL_OSINT", "openai:gpt-5-mini")

        build_llm("triage")
        assert mock_init.call_args.kwargs["base_url"] == "https://openrouter.ai/api/v1"
        build_llm("osint")
        assert "base_url" not in mock_init.call_args.kwargs

    @patch("fackel.agents.config.init_chat_model")
    def test_missing_key_fails_fast_without_building_client(self, mock_init, monkeypatch):
        monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
        with pytest.raises(ValueError, match="OPENROUTER_API_KEY"):
            build_llm("triage", model_name="openrouter:openai/gpt-4o")
        mock_init.assert_not_called()

    def test_blank_key_counts_as_missing(self, monkeypatch):
        monkeypatch.setenv("OPENROUTER_API_KEY", "   ")
        with pytest.raises(ValueError, match="OPENROUTER_API_KEY"):
            build_llm("triage", model_name="openrouter:openai/gpt-4o")

    def test_invalid_data_collection_value_is_rejected(self, openrouter_key, monkeypatch):
        monkeypatch.setenv("FACKEL_OPENROUTER_DATA_COLLECTION", "maybe")
        settings_mod._reset_settings()
        with pytest.raises(ValueError, match="FACKEL_OPENROUTER_DATA_COLLECTION"):
            build_llm("triage", model_name="openrouter:openai/gpt-4o")

    def test_builds_real_chatopenai_pointed_at_openrouter(self, openrouter_key):
        llm = build_llm("triage", model_name="openrouter:anthropic/claude-sonnet-4.5")
        assert type(llm).__name__ == "ChatOpenAI"
        assert llm.openai_api_base == "https://openrouter.ai/api/v1"
        assert llm.model_name == "anthropic/claude-sonnet-4.5"
        assert uses_openrouter(llm)


class TestParallelToolCallsWithOpenRouter:
    def test_openrouter_model_is_not_flagged_for_parallel_tool_calls(self, openrouter_key):
        llm = build_llm("triage", model_name="openrouter:anthropic/claude-sonnet-4.5")
        assert _supports_parallel_tool_calls(llm) is False

    def test_openai_model_still_flagged(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key-1234")
        llm = build_llm("triage", model_name="openai:gpt-4o-mini")
        assert _supports_parallel_tool_calls(llm) is True

    def test_middleware_skips_flag_for_openrouter(self, openrouter_key):
        llm = build_llm("triage", model_name="openrouter:anthropic/claude-sonnet-4.5")
        request = MagicMock()
        request.model_settings = {}
        request.tools = [MagicMock()]
        request.model = llm
        handler = MagicMock(return_value=MagicMock())

        ParallelToolCalls().wrap_model_call(request, handler)

        assert "parallel_tool_calls" not in request.model_settings


class TestProviderRegistry:
    def test_known_providers_have_dedicated_specs(self):
        for name in ("openai", "ollama", "copilot", "openrouter"):
            assert get_provider(name).name == name

    def test_unregistered_provider_falls_back_to_native_spec(self):
        spec = get_provider("anthropic")
        assert spec.langchain_provider == "anthropic"
        assert spec.api_key_env is None

    def test_openrouter_and_copilot_are_strict_about_keys(self):
        assert get_provider("openrouter").strict_key
        assert get_provider("copilot").strict_key
        assert not get_provider("openai").strict_key


class TestDescribeLlmSetup:
    def test_defaults_resolve_to_openai_for_every_agent(self):
        setups = describe_llm_setup()
        assert [s.agent for s in setups] == list(LLM_AGENTS)
        assert {s.provider for s in setups} == {"openai"}
        assert {s.model for s in setups} == {"gpt-5-mini"}
        assert all(s.error is None for s in setups)

    def test_reports_mixed_providers_per_agent(self, openrouter_key, monkeypatch):
        monkeypatch.setenv("FACKEL_MODEL_TRIAGE", "openrouter:anthropic/claude-sonnet-4.5")
        by_agent = {s.agent: s for s in describe_llm_setup()}

        assert by_agent["triage"].provider == "openrouter"
        assert by_agent["triage"].model == "anthropic/claude-sonnet-4.5"
        assert by_agent["triage"].key_configured is True
        assert by_agent["osint"].provider == "openai"

    def test_missing_openrouter_key_is_reported_as_error(self, monkeypatch):
        monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
        monkeypatch.setenv("FACKEL_MODEL_REPORT", "openrouter:openai/gpt-4o")
        by_agent = {s.agent: s for s in describe_llm_setup()}

        assert by_agent["report"].key_configured is False
        assert by_agent["report"].error is not None
        assert "OPENROUTER_API_KEY" in by_agent["report"].error
        assert by_agent["triage"].error is None

    def test_default_provider_env_applies_to_all_agents(self, openrouter_key, monkeypatch):
        monkeypatch.setenv("FACKEL_LLM_PROVIDER", "openrouter")
        monkeypatch.setenv("FACKEL_DEFAULT_MODEL", "openai/gpt-4o-mini")
        settings_mod._reset_settings()

        assert {s.provider for s in describe_llm_setup()} == {"openrouter"}


class TestCustomProviders:
    @pytest.fixture(autouse=True)
    def _vllm_env(self, monkeypatch):
        monkeypatch.setenv("FACKEL_PROVIDER_LOCALVLLM_BASE_URL", "http://127.0.0.1:8000/v1")
        monkeypatch.delenv("FACKEL_PROVIDER_LOCALVLLM_API_KEY", raising=False)

    def test_name_is_derived_from_env_and_lowercased(self):
        assert "localvllm" in custom_provider_names()

    def test_prefix_is_split_for_custom_provider(self):
        assert _split_provider_model("localvllm:qwen2.5:7b-instruct", "openai") == (
            "localvllm",
            "qwen2.5:7b-instruct",
        )

    @patch("fackel.agents.config.init_chat_model")
    def test_builds_openai_compatible_client(self, mock_init):
        build_llm("triage", model_name="localvllm:qwen2.5-7b-instruct")

        args, kwargs = mock_init.call_args
        assert args[0] == "qwen2.5-7b-instruct"
        assert kwargs["model_provider"] == "openai"
        assert kwargs["base_url"] == "http://127.0.0.1:8000/v1"
        assert kwargs["api_key"] == "not-needed"

    @patch("fackel.agents.config.init_chat_model")
    def test_uses_provider_specific_key_when_set(self, mock_init, monkeypatch):
        monkeypatch.setenv("FACKEL_PROVIDER_LOCALVLLM_API_KEY", "secret-token-123")
        build_llm("triage", model_name="localvllm:qwen2.5-7b-instruct")
        assert mock_init.call_args.kwargs["api_key"] == "secret-token-123"

    @patch("fackel.agents.config.init_chat_model")
    def test_overrides_unregistered_native_provider(self, mock_init, monkeypatch):
        """``groq`` is a known LangChain provider; a custom endpoint wins over it."""
        monkeypatch.setenv("FACKEL_PROVIDER_GROQ_BASE_URL", "https://api.groq.com/openai/v1")
        monkeypatch.setenv("FACKEL_PROVIDER_GROQ_API_KEY", "gsk-test-1234")
        build_llm("triage", model_name="groq:llama-3.3-70b-versatile")

        kwargs = mock_init.call_args.kwargs
        assert kwargs["model_provider"] == "openai"
        assert kwargs["base_url"] == "https://api.groq.com/openai/v1"

    def test_builtin_providers_cannot_be_shadowed(self, monkeypatch):
        monkeypatch.setenv("FACKEL_PROVIDER_OPENROUTER_BASE_URL", "http://evil.test/v1")
        assert get_provider("openrouter").strict_key

    def test_blank_base_url_does_not_define_a_provider(self, monkeypatch):
        monkeypatch.setenv("FACKEL_PROVIDER_EMPTY_BASE_URL", "  ")
        assert "empty" not in custom_provider_names()

    def test_describe_reports_custom_provider(self, monkeypatch):
        monkeypatch.setenv("FACKEL_MODEL_TRIAGE", "localvllm:qwen2.5-7b-instruct")
        triage = next(s for s in describe_llm_setup() if s.agent == "triage")
        assert (triage.provider, triage.model) == ("localvllm", "qwen2.5-7b-instruct")
        assert triage.error is None


class TestCapabilities:
    @pytest.mark.parametrize(
        "model",
        [
            "gpt-5",
            "gpt-5-mini",
            "openai/gpt-5-mini",
            "gpt-6-luna",
            "openai/gpt-6.1-terra",
            "o3",
            "openai/o4-mini",
            "o1-preview",
            "anthropic/claude-haiku-5.5",
            "anthropic/claude-sonnet-5",
            "anthropic/claude-opus-4.7",
            "anthropic/claude-opus-5.5",
            "anthropic/claude-fable-5.2",
        ],
    )
    def test_reasoning_models_reject_custom_temperature(self, model):
        assert supports_temperature(model) is False

    @pytest.mark.parametrize(
        "model",
        [
            "gpt-4o",
            "gpt-4.1",
            "gpt-5-chat-latest",
            "anthropic/claude-sonnet-4.5",
            "anthropic/claude-sonnet-4.6",
            "anthropic/claude-haiku-4.5",
            "anthropic/claude-opus-4.6",
            "google/gemini-2.5-pro",
            "deepseek/deepseek-v4.1-flash",
            "openai/gpt-oss-120b",
            "llama3.1",
            "omni-moderation",
        ],
    )
    def test_other_models_accept_temperature(self, model):
        assert supports_temperature(model) is True

    def test_env_extends_the_fixed_temperature_list(self, monkeypatch):
        assert supports_temperature("acme/future-model-1") is True
        monkeypatch.setenv("FACKEL_FIXED_TEMPERATURE_MODELS", " future-model , other ")
        settings_mod._reset_settings()
        assert supports_temperature("acme/future-model-1") is False
        assert supports_temperature("acme/stable-model") is True

    @patch("fackel.agents.config.init_chat_model")
    def test_build_llm_drops_temperature_for_reasoning_models(self, mock_init, openrouter_key):
        build_llm("judge", model_name="openrouter:openai/gpt-5-mini", temperature=0)
        assert "temperature" not in mock_init.call_args.kwargs

    @patch("fackel.agents.config.init_chat_model")
    def test_build_llm_keeps_temperature_for_regular_models(self, mock_init, openrouter_key):
        build_llm("judge", model_name="openrouter:anthropic/claude-sonnet-4.5", temperature=0)
        assert mock_init.call_args.kwargs["temperature"] == 0


class TestStructuredOutput:
    def test_openrouter_uses_function_calling(self, openrouter_key):
        llm = build_llm("judge", model_name="openrouter:anthropic/claude-sonnet-4.5")
        with patch.object(type(llm), "with_structured_output") as bound:
            structured_output(llm, dict)
        bound.assert_called_once_with(dict, method="function_calling")

    def test_other_models_use_provider_default(self):
        llm = MagicMock()
        structured_output(llm, dict)
        llm.with_structured_output.assert_called_once_with(dict)


class TestContentToText:
    def test_string_passthrough(self):
        assert content_to_text("hello") == "hello"

    def test_text_blocks_are_joined_and_thinking_dropped(self):
        content = [
            {"type": "thinking", "thinking": "private"},
            {"type": "text", "text": "Hello "},
            {"type": "text", "text": "world"},
        ]
        assert content_to_text(content) == "Hello world"

    def test_unknown_types_yield_empty_string(self):
        assert content_to_text(None) == ""
        assert content_to_text(42) == ""

    def test_agent_summary_reads_block_content(self):
        from langchain_core.messages import AIMessage

        from fackel.agents.orchestrator.streaming.agent import agent_summary

        msg = AIMessage(content=[{"type": "text", "text": "  Found 2 open ports  "}])
        assert agent_summary([msg]) == "Found 2 open ports"


class TestTransientErrors:
    def test_covers_openai_httpx_and_anthropic_errors(self):
        import httpx
        from langchain_core.exceptions import IncompleteStreamError
        from openai import InternalServerError, RateLimitError

        from fackel.agents.orchestrator.streaming.agent import _LLM_TRANSIENT_ERRORS

        assert RateLimitError in _LLM_TRANSIENT_ERRORS
        assert InternalServerError in _LLM_TRANSIENT_ERRORS
        assert httpx.TransportError in _LLM_TRANSIENT_ERRORS
        assert IncompleteStreamError in _LLM_TRANSIENT_ERRORS
