"""Tests for flattening streamed chunk content to display text.

Regression: Anthropic/Bedrock-style models stream ``AIMessageChunk.content``
as a list of content blocks rather than a plain string. Emitting the raw list
on the ``token`` event made the CLI renderer do ``str + list`` and crash the
whole scan with "can only concatenate str (not list) to str".
"""

from __future__ import annotations

from langchain_core.messages import AIMessageChunk

from fackel.agents.orchestrator import streaming
from fackel.agents.orchestrator.streaming.agent import _AgentStreamer, _chunk_text


class TestChunkText:
    def test_str_content_passes_through(self) -> None:
        assert _chunk_text("hello") == "hello"

    def test_list_of_text_blocks_is_joined(self) -> None:
        content = [
            {"type": "text", "text": "hel", "index": 0},
            {"type": "text", "text": "lo", "index": 0},
        ]
        assert _chunk_text(content) == "hello"

    def test_non_text_blocks_are_dropped(self) -> None:
        content = [
            {"type": "thinking", "thinking": "secret reasoning", "index": 0},
            {"type": "text", "text": "visible", "index": 1},
        ]
        assert _chunk_text(content) == "visible"

    def test_bare_string_blocks(self) -> None:
        assert _chunk_text(["a", "b"]) == "ab"

    def test_unexpected_type_is_empty(self) -> None:
        assert _chunk_text(None) == ""


class TestOnMessageChunkEmitsText:
    def teardown_method(self) -> None:
        streaming.set_event_callback(None)

    def _events(self) -> list[tuple[str, str, dict]]:
        events: list[tuple[str, str, dict]] = []
        streaming.set_event_callback(lambda p, e, d: events.append((p, e, d)))
        return events

    def test_list_content_chunk_emits_str_token(self) -> None:
        events = self._events()
        streamer = _AgentStreamer(agent=object(), phase="osint")
        chunk = AIMessageChunk(
            content=[{"type": "text", "text": "partial answer", "index": 0}]
        )
        streamer._on_message_chunk((chunk, {}))
        tokens = [d["content"] for p, e, d in events if e == "token"]
        assert tokens == ["partial answer"]
        assert all(isinstance(t, str) for t in tokens)

    def test_reasoning_only_chunk_emits_nothing(self) -> None:
        events = self._events()
        streamer = _AgentStreamer(agent=object(), phase="osint")
        chunk = AIMessageChunk(
            content=[{"type": "thinking", "thinking": "...", "index": 0}]
        )
        streamer._on_message_chunk((chunk, {}))
        assert [e for p, e, d in events if e == "token"] == []
