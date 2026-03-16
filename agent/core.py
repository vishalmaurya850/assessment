"""
CodeSentinel Core — ReAct Agent Orchestration Loop

Implements:
  Reason → Act (call tool) → Observe (tool result) → ... → Final Report

Uses OpenAI function calling to let the model decide which tools to run
and in which order, based on observations from previous tool calls.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from openai import OpenAI

from agent.memory import Memory
from agent.prompts import SYSTEM_PROMPT, build_task_prompt
from agent.tools import TOOL_SCHEMAS, dispatch_tool

load_dotenv()


# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

DEFAULT_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o")
DEFAULT_MAX_TOKENS = int(os.environ.get("OPENAI_MAX_TOKENS", "4096"))
DEFAULT_TEMPERATURE = float(os.environ.get("OPENAI_TEMPERATURE", "0.1"))
DEFAULT_MAX_ITERATIONS = int(os.environ.get("AGENT_MAX_ITERATIONS", "10"))


# ─────────────────────────────────────────────────────────────────────────────
# CodeSentinelAgent
# ─────────────────────────────────────────────────────────────────────────────

class CodeSentinelAgent:
    """
    The main CodeSentinel agent.

    Implements a ReAct (Reason + Act) loop using OpenAI function calling:
      1. User provides code
      2. Agent reasons about which tool to call next
      3. Tool runs and returns structured results
      4. Agent observes results and decides next step
      5. Repeat until agent produces a final text response (the report)
    """

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        temperature: float = DEFAULT_TEMPERATURE,
        max_iterations: int = DEFAULT_MAX_ITERATIONS,
        verbose: bool = False,
    ) -> None:
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.max_iterations = max_iterations
        self.verbose = verbose

        api_key = os.environ.get("OPENAI_API_KEY")
        if not api_key:
            raise EnvironmentError(
                "OPENAI_API_KEY environment variable is not set. "
                "Copy .env.example to .env and add your key."
            )

        self.client = OpenAI(api_key=api_key)
        self.memory = Memory(system_prompt=SYSTEM_PROMPT)

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def review(
        self,
        code: str,
        filename: str = "<snippet>",
    ) -> dict[str, Any]:
        """
        Run a full code review on `code`.

        Returns:
            {
                "report": str,          # The full markdown report
                "tool_calls_made": int, # Number of tools called
                "latency_seconds": float,
                "tokens_used": int,
            }
        """
        self.memory.clear()
        start_time = time.time()
        tokens_used = 0
        tool_calls_made = 0

        # Seed the conversation with the task
        task_prompt = build_task_prompt(code=code, filename=filename)
        self.memory.add_message("user", task_prompt)

        for iteration in range(self.max_iterations):
            if self.verbose:
                print(f"\n[CodeSentinel] Iteration {iteration + 1}/{self.max_iterations}")

            response = self.client.chat.completions.create(
                model=self.model,
                messages=self.memory.get_messages(),
                tools=TOOL_SCHEMAS,
                tool_choice="auto",
                max_tokens=self.max_tokens,
                temperature=self.temperature,
            )

            tokens_used += response.usage.total_tokens if response.usage else 0
            message = response.choices[0].message
            finish_reason = response.choices[0].finish_reason

            # ── Agent chose to call one or more tools ──────────────────
            if finish_reason == "tool_calls" and message.tool_calls:
                self.memory.add_tool_call(message.tool_calls[0])

                for tool_call in message.tool_calls:
                    tool_name = tool_call.function.name
                    try:
                        arguments = json.loads(tool_call.function.arguments)
                    except json.JSONDecodeError:
                        arguments = {}

                    if self.verbose:
                        print(f"  → Calling tool: {tool_name}")

                    result = dispatch_tool(tool_name, arguments)
                    tool_calls_made += 1

                    self.memory.add_tool_result(
                        tool_call_id=tool_call.id,
                        name=tool_name,
                        content=result,
                    )

            # ── Agent produced the final report ────────────────────────
            elif finish_reason == "stop" and message.content:
                report = message.content
                latency = time.time() - start_time

                if self.verbose:
                    print(f"\n[CodeSentinel] Done in {latency:.1f}s | "
                          f"Tools called: {tool_calls_made} | Tokens: {tokens_used}")

                return {
                    "report": report,
                    "tool_calls_made": tool_calls_made,
                    "latency_seconds": round(latency, 2),
                    "tokens_used": tokens_used,
                    "iterations": iteration + 1,
                }

            else:
                # Unexpected finish — break safely
                break

        # Fallback if max iterations reached without a final response
        latency = time.time() - start_time
        return {
            "report": "⚠️ CodeSentinel reached max iterations without producing a final report. "
                      "Try simplifying the input or increasing AGENT_MAX_ITERATIONS.",
            "tool_calls_made": tool_calls_made,
            "latency_seconds": round(latency, 2),
            "tokens_used": tokens_used,
            "iterations": self.max_iterations,
        }

    def review_file(self, path: str | Path) -> dict[str, Any]:
        """Convenience wrapper — read a file and review it."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")
        if path.suffix not in (".py",):
            raise ValueError(f"CodeSentinel only supports Python files (.py). Got: {path.suffix}")
        code = path.read_text(encoding="utf-8")
        return self.review(code=code, filename=str(path))
