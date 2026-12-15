"""Tests for the scan-start LLM configuration preflight."""

from __future__ import annotations

import pytest
import typer
from rich.console import Console

from cli import main as cli_main
from fackel import settings as settings_mod
from fackel.agents.config import LLM_AGENTS


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for agent in LLM_AGENTS:
        monkeypatch.delenv(f"FACKEL_MODEL_{agent.upper()}", raising=False)
    for var in ("FACKEL_LLM_PROVIDER", "FACKEL_DEFAULT_MODEL", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(
        cli_main, "console", Console(width=200, force_terminal=False, color_system=None)
    )
    settings_mod._reset_settings()
    yield
    settings_mod._reset_settings()


def test_default_openai_setup_passes(capsys):
    cli_main._preflight_llm(show_table=False)
    assert "LLM configuration error" not in capsys.readouterr().out


def test_missing_openrouter_key_aborts_with_exit_code_2(monkeypatch, capsys):
    monkeypatch.setenv("FACKEL_MODEL_TRIAGE", "openrouter:anthropic/claude-sonnet-4.5")

    with pytest.raises(typer.Exit) as exc:
        cli_main._preflight_llm(show_table=False)

    assert exc.value.exit_code == 2
    out = capsys.readouterr().out
    assert "triage" in out
    assert "OPENROUTER_API_KEY" in out


def test_configured_openrouter_key_passes_and_table_lists_models(monkeypatch, capsys):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-key-1234")
    monkeypatch.setenv("FACKEL_MODEL_TRIAGE", "openrouter:anthropic/claude-sonnet-4.5")

    cli_main._preflight_llm(show_table=True)

    out = capsys.readouterr().out
    assert "anthropic/claude-sonnet-4.5" in out
    assert "OPENROUTER_API_KEY" in out
    assert "gpt-5-mini" in out
