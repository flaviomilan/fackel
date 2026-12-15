"""Normalise chat-model message content to plain text.

``AIMessage.content`` is a ``str`` for OpenAI-style models but a list of
content blocks (``[{"type": "text", "text": "…"}, {"type": "thinking", …}]``)
for Anthropic/Bedrock-style ones, which are reachable through OpenRouter and
native providers.  Code that treats the content as text must go through
:func:`content_to_text`.
"""

from __future__ import annotations

from typing import Any


def content_to_text(content: Any) -> str:
    """Flatten message *content* to its text.

    Strings pass through; lists contribute the text of their string and
    ``text`` blocks (reasoning and other non-text blocks are dropped);
    anything else yields an empty string.
    """
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [
            block if isinstance(block, str) else str(block.get("text", ""))
            for block in content
            if isinstance(block, (str, dict))
        ]
        return "".join(parts)
    return ""
