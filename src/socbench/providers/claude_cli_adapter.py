"""Claude Code CLI adapter — drive the agent loop through a local ``claude``
binary instead of the Anthropic API.

This routes each adapter turn through ``claude --print`` (headless Claude Code),
so renderings run on a Claude subscription (Pro/Max) rather than metered API
tokens. It exists for **free, local, experimental exploration**, not for
producing numbers comparable to the published API-based results:

- Claude Code injects its own harness/tool scaffolding into the context
  (~10k tokens even with ``--system-prompt`` overriding the persona prompt and
  settings isolated), so the controlled, forbidden-token-checked prompt that
  the API adapters send is *not* what the model sees here. Scores are therefore
  not comparable to the ``anthropic`` provider rows.
- The subscription picks the model (and may fall back under load), so the
  pinned ``model`` is approximate — ``provider_raw`` records the canonical model
  the CLI actually used.
- Each turn spawns a process (seconds of startup), so latency rollups reflect
  CLI overhead, not model speed.
- Marginal cost is zero (subscription), so this provider has no pricing entry
  and the cost rollup attributes $0; the equivalent list cost the CLI reports is
  stashed in ``provider_raw`` for visibility.

Design: Claude Code is a full agent with its own tool loop, not a raw
completion endpoint. socbench already owns the multi-turn loop and executes the
read-only tools itself, so this adapter uses the CLI as a *single-turn action
selector*. Each ``invoke`` renders the conversation + the persona's tool
schemas into one prompt and asks, via ``--json-schema`` structured output, for
exactly one next action: either a ``tool_call`` or the final
``submit_assessment``. socbench dispatches it and feeds the result back on the
next turn, exactly as it does for the API adapters.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
import time
from typing import Any

from socbench.providers.base import (
    Adapter,
    AdapterRequest,
    AdapterResponse,
    AdapterToolCall,
    FatalAdapterError,
    Message,
    RetryableAdapterError,
    TokenUsage,
)

# Claude Code built-in tools we never want the subprocess to execute. Structured
# output already steers it to emit JSON rather than act, but disabling the file
# and shell tools makes the subprocess hermetic even if it is tempted to "look
# around" — it has no business touching the host while standing in for a model.
_DISALLOWED_TOOLS = (
    "Bash",
    "Read",
    "Edit",
    "Write",
    "Glob",
    "Grep",
    "WebFetch",
    "WebSearch",
    "Task",
    "TodoWrite",
    "NotebookEdit",
)

# Guardrail against a CLI call wedging and pinning a rendering slot. The config
# timeout_seconds governs the loop; this is a hard subprocess ceiling on top.
_DEFAULT_TIMEOUT_S = 180.0


class ClaudeCLIAdapter(Adapter):
    """Single-turn action selector backed by the ``claude`` CLI.

    The ``claude`` binary must be on PATH (override with ``SOCBENCH_CLAUDE_BIN``).
    ``model`` is passed through to ``--model`` (e.g. ``sonnet``, ``opus``, or a
    full model id); the subscription decides what actually serves the request.
    """

    provider_name = "claude_cli"

    def __init__(self, model: str) -> None:
        self.model = model
        bin_path = os.environ.get("SOCBENCH_CLAUDE_BIN") or shutil.which("claude")
        if not bin_path:
            raise FatalAdapterError(
                "claude CLI not found on PATH. Install Claude Code "
                "(https://claude.com/claude-code) or set SOCBENCH_CLAUDE_BIN to "
                "the binary path."
            )
        self._bin: str = bin_path
        try:
            self._timeout_s = float(
                os.environ.get("SOCBENCH_CLAUDE_TIMEOUT_S", _DEFAULT_TIMEOUT_S)
            )
        except ValueError:
            self._timeout_s = _DEFAULT_TIMEOUT_S

    # -- Adapter contract ----------------------------------------------------

    async def invoke(self, request: AdapterRequest) -> AdapterResponse:
        decision_schema = _decision_schema(
            request.tool_schemas,
            request.output_contract_tool_name,
            force_final_answer=request.force_final_answer,
        )
        prompt = _render_prompt(request)

        argv = [
            self._bin,
            "--print",
            "--output-format",
            "json",
            "--json-schema",
            json.dumps(decision_schema),
            "--system-prompt",
            request.system_prompt,
            # Hermetic: load no user/project/local settings, and ignore every
            # ambient MCP config. Without this the subprocess would inherit the
            # calling session's MCP servers and settings.
            "--setting-sources",
            "",
            "--strict-mcp-config",
            "--model",
            self.model,
            "--disallowed-tools",
            *_DISALLOWED_TOOLS,
        ]

        start = time.monotonic()
        # Run from a throwaway cwd so Claude Code does not discover the socbench
        # repo as its "project" and pull in its files or settings.
        with tempfile.TemporaryDirectory(prefix="socbench-claude-cli-") as cwd:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=cwd,
                )
            except OSError as exc:
                raise FatalAdapterError(
                    f"failed to launch claude CLI ({self._bin!r}): {exc}"
                ) from exc

            try:
                stdout_b, stderr_b = await asyncio.wait_for(
                    proc.communicate(prompt.encode("utf-8")),
                    timeout=self._timeout_s,
                )
            except TimeoutError as exc:
                proc.kill()
                await proc.wait()
                raise RetryableAdapterError(
                    f"claude CLI timed out after {self._timeout_s:.0f}s"
                ) from exc
        elapsed_ms = int((time.monotonic() - start) * 1000)

        stdout = stdout_b.decode("utf-8", "replace").strip()
        stderr = stderr_b.decode("utf-8", "replace").strip()

        if proc.returncode != 0:
            # Non-zero exit is usually transient (rate limit / usage cap /
            # network); let the loop back off and retry.
            raise RetryableAdapterError(
                f"claude CLI exited {proc.returncode}: {stderr or stdout or '<no output>'}"
            )

        envelope = _parse_envelope(stdout, stderr)
        return _to_response(
            envelope,
            request.output_contract_tool_name,
            elapsed_ms,
        )


# ---------------------------------------------------------------------------
# Request shaping
# ---------------------------------------------------------------------------


def _decision_schema(
    tool_schemas: list[dict[str, Any]],
    submit_tool_name: str,
    *,
    force_final_answer: bool,
) -> dict[str, Any]:
    """JSON Schema for the single next action the CLI must emit.

    ``tool_name`` is constrained to the persona's tool names; ``arguments`` is
    left open (socbench validates tool/submit args downstream, and a malformed
    call is a real defect we want surfaced, not masked). Under
    ``force_final_answer`` the only allowed action is ``submit_assessment`` so
    the model commits this turn.
    """
    non_submit_names = [
        t["name"] for t in tool_schemas if t["name"] != submit_tool_name
    ]
    if force_final_answer or not non_submit_names:
        actions = ["submit_assessment"]
    else:
        actions = ["tool_call", "submit_assessment"]

    tool_name_schema: dict[str, Any] = {"type": "string"}
    if non_submit_names:
        tool_name_schema["enum"] = non_submit_names

    return {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": actions},
            "tool_name": tool_name_schema,
            "arguments": {"type": "object"},
        },
        "required": ["action", "arguments"],
        "additionalProperties": False,
    }


def _render_prompt(request: AdapterRequest) -> str:
    """Render the conversation + tool catalog + decision protocol into one
    prompt. The persona/playbook system prompt is passed separately via
    ``--system-prompt``; this is the user-turn content.
    """
    parts: list[str] = []

    parts.append(_render_conversation(request.messages))

    parts.append("\n# Available tools\n")
    parts.append(
        "Call exactly one of these per turn, or submit your final assessment "
        "when you have enough evidence.\n"
    )
    for tool in request.tool_schemas:
        if tool["name"] == request.output_contract_tool_name:
            continue
        parts.append(
            f"\n## {tool['name']}\n{tool.get('description', '').strip()}\n"
            f"Arguments schema:\n```json\n{json.dumps(tool['schema'], indent=2)}\n```\n"
        )

    parts.append(
        f"\n## {request.output_contract_tool_name} (final answer)\n"
        "Submit your verdict. Arguments must match the Output Contract in the "
        "system prompt:\n"
        f"```json\n{json.dumps(request.output_contract_schema, indent=2)}\n```\n"
    )

    parts.append(
        "\n# Respond\n"
        "Reply with a single JSON object and nothing else:\n"
        '- To use a tool: {"action": "tool_call", "tool_name": "<name>", '
        '"arguments": {<args matching that tool\'s schema>}}\n'
        '- To finish: {"action": "submit_assessment", "arguments": '
        "{<fields matching the Output Contract>}}\n"
    )
    if request.force_final_answer:
        parts.append(
            "\nBudget is exhausted: you MUST submit_assessment now with your "
            "best-effort answer.\n"
        )
    return "".join(parts)


def _render_conversation(messages: list[Message]) -> str:
    """Flatten the rolling conversation into a readable transcript.

    The CLI has no native tool-call/tool-result channel, so prior model tool
    calls and their results are serialised inline.
    """
    lines: list[str] = ["# Investigation so far\n"]
    for msg in messages:
        if msg.role == "user":
            lines.append(f"\n[TASK]\n{msg.content}\n")
        elif msg.role == "assistant":
            if msg.content:
                lines.append(f"\n[YOU SAID]\n{msg.content}\n")
            if msg.tool_call is not None:
                lines.append(
                    f"\n[YOU CALLED] {msg.tool_call.name}("
                    f"{json.dumps(msg.tool_call.args)})\n"
                )
        elif msg.role == "tool":
            lines.append(f"\n[TOOL RESULT]\n{msg.content}\n")
    return "".join(lines)


# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------


def _parse_envelope(stdout: str, stderr: str) -> dict[str, Any]:
    try:
        envelope = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RetryableAdapterError(
            f"claude CLI returned non-JSON output: {exc}; "
            f"stdout={stdout[:500]!r} stderr={stderr[:500]!r}"
        ) from exc
    if not isinstance(envelope, dict):
        raise RetryableAdapterError(
            f"claude CLI JSON was not an object: {stdout[:500]!r}"
        )
    if envelope.get("is_error"):
        # subtype/result carry the reason (e.g. usage limit, auth). These are
        # usually transient at the subscription level; retry/back off.
        raise RetryableAdapterError(
            f"claude CLI reported error (subtype={envelope.get('subtype')!r}): "
            f"{envelope.get('result') or stderr or '<no detail>'}"
        )
    return envelope


def _to_response(
    envelope: dict[str, Any], submit_tool_name: str, elapsed_ms: int
) -> AdapterResponse:
    decision = envelope.get("structured_output")
    if not isinstance(decision, dict):
        # Fall back to parsing the raw `result` string if structured_output is
        # absent (older CLI builds); otherwise it's a retryable malformed turn.
        decision = _coerce_decision(envelope.get("result"))

    action = decision.get("action")
    arguments = decision.get("arguments")
    if not isinstance(arguments, dict):
        arguments = {}

    usage = _extract_usage(envelope)
    raw = _debug_payload(envelope)

    if action == "submit_assessment":
        return AdapterResponse(
            finish_reason="submit_assessment",
            text="",
            submit_assessment_args=dict(arguments),
            usage=usage,
            wall_time_ms=elapsed_ms,
            provider_raw=raw,
        )
    if action == "tool_call":
        name = decision.get("tool_name")
        if not isinstance(name, str) or not name:
            raise RetryableAdapterError(
                f"claude CLI tool_call missing tool_name: {decision!r}"
            )
        if name == submit_tool_name:
            # The model picked the submit tool via the tool_call branch; honour
            # it as a final answer rather than a dispatched tool.
            return AdapterResponse(
                finish_reason="submit_assessment",
                submit_assessment_args=dict(arguments),
                usage=usage,
                wall_time_ms=elapsed_ms,
                provider_raw=raw,
            )
        return AdapterResponse(
            finish_reason="tool_call",
            tool_call=AdapterToolCall(
                id=f"claude_cli_{name}_{elapsed_ms}",
                name=name,
                args=dict(arguments),
            ),
            usage=usage,
            wall_time_ms=elapsed_ms,
            provider_raw=raw,
        )
    raise RetryableAdapterError(
        f"claude CLI returned unknown action {action!r}: {decision!r}"
    )


def _coerce_decision(result: Any) -> dict[str, Any]:
    if isinstance(result, str):
        try:
            parsed = json.loads(result)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    raise RetryableAdapterError(
        f"claude CLI missing structured_output and unparseable result: {result!r}"
    )


def _extract_usage(envelope: dict[str, Any]) -> TokenUsage:
    """Map the CLI usage block onto :class:`TokenUsage`.

    ``prompt_tokens`` is the uncached input for the call (raw input plus any
    cache-creation tokens, which Anthropic bills at the input rate), and
    ``cached_tokens`` is the cache-read subset — matching the Anthropic adapter's
    convention.
    """
    usage = envelope.get("usage")
    if not isinstance(usage, dict):
        return TokenUsage()
    input_tokens = int(usage.get("input_tokens", 0) or 0)
    cache_creation = int(usage.get("cache_creation_input_tokens", 0) or 0)
    cache_read = int(usage.get("cache_read_input_tokens", 0) or 0)
    output_tokens = int(usage.get("output_tokens", 0) or 0)
    details = usage.get("output_tokens_details")
    thinking = 0
    if isinstance(details, dict):
        thinking = int(details.get("thinking_tokens", 0) or 0)
    return TokenUsage(
        prompt_tokens=input_tokens + cache_creation,
        cached_tokens=cache_read,
        output_tokens=output_tokens,
        reasoning_tokens=thinking,
    )


def _debug_payload(envelope: dict[str, Any]) -> dict[str, Any]:
    """Small opaque record of what the subscription actually did: the canonical
    model and the equivalent API list cost the CLI reports (marginal cost on a
    subscription is zero, so this never enters the priced rollup).
    """
    model_usage = envelope.get("modelUsage")
    canonical = None
    if isinstance(model_usage, dict) and model_usage:
        canonical = next(iter(model_usage))
    return {
        "canonical_model": canonical,
        "cli_equivalent_cost_usd": envelope.get("total_cost_usd"),
        "num_turns": envelope.get("num_turns"),
    }


__all__ = ["ClaudeCLIAdapter"]
