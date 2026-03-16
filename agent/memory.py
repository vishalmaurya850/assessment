"""
CodeSentinel Memory Manager — context window management for the ReAct loop.
"""

from __future__ import annotations

import tiktoken
from typing import Any


# Maximum tokens to keep in the conversation context before truncating
MAX_CONTEXT_TOKENS = 12_000
MODEL_ENCODING = "cl100k_base"  # encoding used by gpt-4o


class Memory:
    """
    Manages the conversation history for the agent's ReAct loop.
    Automatically truncates old messages when the context window fills up,
    always preserving the system prompt and the most recent user message.
    """

    def __init__(self, system_prompt: str, max_tokens: int = MAX_CONTEXT_TOKENS) -> None:
        self.system_prompt = system_prompt
        self.max_tokens = max_tokens
        self._history: list[dict[str, Any]] = []
        self._encoder = tiktoken.get_encoding(MODEL_ENCODING)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add_message(self, role: str, content: str) -> None:
        """Append a message to the history."""
        self._history.append({"role": role, "content": content})
        self._truncate_if_needed()

    def add_tool_call(self, tool_call: Any) -> None:
        """Record an assistant tool call."""
        self._history.append({
            "role": "assistant",
            "content": None,
            "tool_calls": [tool_call],
        })

    def add_tool_result(self, tool_call_id: str, name: str, content: str) -> None:
        """Record a tool result."""
        self._history.append({
            "role": "tool",
            "tool_call_id": tool_call_id,
            "name": name,
            "content": content,
        })

    def get_messages(self) -> list[dict[str, Any]]:
        """Return messages ready to pass to the OpenAI API."""
        system_msg = {"role": "system", "content": self.system_prompt}
        return [system_msg] + self._history

    def clear(self) -> None:
        """Reset history (keeps system prompt)."""
        self._history = []

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _count_tokens(self, messages: list[dict[str, Any]]) -> int:
        """Estimate total token count for a list of messages."""
        total = 0
        for msg in messages:
            content = msg.get("content") or ""
            if isinstance(content, str):
                total += len(self._encoder.encode(content))
            # Add overhead per message
            total += 4
        return total

    def _truncate_if_needed(self) -> None:
        """
        If history exceeds max_tokens, remove old messages from the front
        while preserving the first user message (which contains the code)
        and all recent messages.
        """
        all_messages = self.get_messages()
        if self._count_tokens(all_messages) <= self.max_tokens:
            return

        # Keep system + first user message (the code to review).
        # Trim from message index 1 onward (after system).
        preserved_tail = max(4, len(self._history) // 2)
        self._history = self._history[-preserved_tail:]
