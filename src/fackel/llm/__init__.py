"""LLM provider selection and configuration."""

from fackel.llm.providers import (
    ProviderSpec,
    custom_provider_names,
    get_provider,
    structured_output,
    supports_temperature,
    uses_openrouter,
)

__all__ = [
    "ProviderSpec",
    "custom_provider_names",
    "get_provider",
    "structured_output",
    "supports_temperature",
    "uses_openrouter",
]
