"""agy CLI adapter — drive the agent loop through a local ``agy`` binary.

``agy`` is a Claude-Code-style multi-model agent CLI (Gemini, Claude, GPT-OSS,
…). Like :mod:`socbench.providers.claude_cli_adapter` this routes each adapter
turn through ``agy --print`` so renderings run on an ``agy`` subscription rather
than metered API tokens. It is for **free, local, experimental exploration**,
not for numbers comparable to the published API results — the CLI injects its
own harness scaffolding, the subscription picks/limits the model, and each turn
spawns a process.

Differences from the Claude Code CLI that shape this adapter:

- **No ``--system-prompt`` override.** The persona/playbook prompt is folded
  into the prompt body (a ``# System`` preamble) instead of a system slot.
- **No ``--disallowed-tools``.** agy is an autonomous agent that reflexively
  calls its own shell tool; a headless, un-approved tool is auto-denied and agy
  returns an EMPTY response, so it cannot act as a plain structured-output
  backend. The adapter therefore runs agy with
  ``--dangerously-skip-permissions --sandbox``: the bypass lets agy actually
  produce its structured answer, and ``--sandbox`` confines its terminal
  actions. **This auto-approves whatever tools agy's model chooses
  (sandbox-confined) — acceptable for a local experiment on trusted data, never
  for untrusted input.** ``SOCBENCH_AGY_UNSAFE=0`` drops the bypass (agy then
  fails every headless render — safe but useless). Because agy runs its own
  loop, each turn is slow (tens of seconds) and its internal shell flailing is
  overhead; the *action it returns* is still the model's choice over socbench's
  tools, which is what the loop consumes.
- **The prompt is the value of ``--print``**, not stdin; other flags precede it.
- **Envelope.** ``agy --output-format json`` returns ``{status, response,
  structured_output, error, usage{input_tokens, output_tokens, thinking_tokens,
  cache_read_tokens, total_tokens}, …}``. ``status`` is ``SUCCESS`` or
  ``ERROR``; quota/transient failures carry ``error`` and are retryable.

Protocol is identical to the Claude CLI adapter: socbench owns the multi-turn
loop and executes the tools; each ``invoke`` asks the CLI, via ``--json-schema``
structured output, for exactly one next action (a ``tool_call`` or the final
``submit_assessment``).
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

_DEFAULT_TIMEOUT_S = 180.0


class AgyCLIAdapter(Adapter):
    """Single-turn action selector backed by the ``agy`` CLI.

    The ``agy`` binary must be on PATH (override with ``SOCBENCH_AGY_BIN``).
    ``model`` is passed to ``--model`` (e.g. ``gemini-3.8-flash-medium``,
    ``claude-sonnet-4-6``); the subscription decides what actually serves and
    enforces per-model quotas.
    """

    provider_name = "agy_cli"

    def __init__(self, model: str) -> None:
        self.model = model
        bin_path = os.environ.get("SOCBENCH_AGY_BIN") or shutil.which("agy")
        if not bin_path:
            raise FatalAdapterError(
                "agy CLI not found on PATH. Install it or set SOCBENCH_AGY_BIN "
                "to the binary path."
            )
        self._bin: str = bin_path
        try:
            self._timeout_s = float(
                os.environ.get("SOCBENCH_AGY_TIMEOUT_S", _DEFAULT_TIMEOUT_S)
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
            "--output-format",
            "json",
            "--json-schema",
            json.dumps(decision_schema),
            "--model",
            self.model,
            # SECURITY: agy is an autonomous agent that reflexively invokes its
            # own shell tool. In headless mode an un-approved tool is auto-denied
            # and agy returns an EMPTY response, so it cannot act as a plain
            # structured-output backend without permissions bypassed. We pair the
            # bypass with --sandbox, which confines agy's terminal actions. This
            # auto-approves whatever tools agy's model chooses (sandbox-confined):
            # acceptable for a local experiment, NOT for untrusted input. Set
            # SOCBENCH_AGY_UNSAFE=0 to drop the bypass (agy will then fail every
            # render in headless mode — the only safe-but-useless configuration).
            *(
                ["--dangerously-skip-permissions", "--sandbox"]
                if os.environ.get("SOCBENCH_AGY_UNSAFE", "1") != "0"
                else []
            ),
            # The prompt is the VALUE of --print; keep it last.
            "--print",
            prompt,
        ]

        start = time.monotonic()
        # Throwaway cwd so agy does not adopt the socbench repo as its project.
        with tempfile.TemporaryDirectory(prefix="socbench-agy-cli-") as cwd:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=cwd,
                )
            except OSError as exc:
                raise FatalAdapterError(
                    f"failed to launch agy CLI ({self._bin!r}): {exc}"
                ) from exc

            try:
                stdout_b, stderr_b = await asyncio.wait_for(
                    proc.communicate(), timeout=self._timeout_s
                )
            except TimeoutError as exc:
                proc.kill()
                await proc.wait()
                raise RetryableAdapterError(
                    f"agy CLI timed out after {self._timeout_s:.0f}s"
                ) from exc
        elapsed_ms = int((time.monotonic() - start) * 1000)

        stdout = stdout_b.decode("utf-8", "replace").strip()
        stderr = stderr_b.decode("utf-8", "replace").strip()

        if proc.returncode != 0:
            raise RetryableAdapterError(
                f"agy CLI exited {proc.returncode}: {stderr or stdout or '<no output>'}"
            )

        envelope = _parse_envelope(stdout, stderr)
        return _to_response(envelope, request.output_contract_tool_name, elapsed_ms)


# ---------------------------------------------------------------------------
# Request shaping
# ---------------------------------------------------------------------------


def _decision_schema(
    tool_schemas: list[dict[str, Any]],
    submit_tool_name: str,
    *,
    force_final_answer: bool,
) -> dict[str, Any]:
    """JSON Schema for the single next action (see claude_cli adapter for the
    rationale). Under ``force_final_answer`` the only action is submit.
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
    """Render the full prompt. Unlike the Claude CLI adapter, agy has no system-
    prompt slot, so the persona/playbook prompt is prepended as a ``# System``
    preamble ahead of the conversation, tool catalog, and decision protocol.
    """
    parts: list[str] = [
        "# System\n",
        request.system_prompt.strip(),
        "\n\n",
        _render_conversation(request.messages),
    ]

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
        "Submit your verdict. Arguments must match this Output Contract:\n"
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
    """Flatten the rolling conversation into a readable transcript."""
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
    # agy may emit non-JSON preamble lines before the result object; take the
    # last JSON object line.
    envelope = _last_json_object(stdout)
    if envelope is None:
        raise RetryableAdapterError(
            f"agy CLI returned no JSON object: stdout={stdout[:500]!r} "
            f"stderr={stderr[:500]!r}"
        )
    status = envelope.get("status")
    if status and status != "SUCCESS":
        # ERROR (e.g. RESOURCE_EXHAUSTED/429) — transient at the subscription
        # level; let the loop back off and retry.
        raise RetryableAdapterError(
            f"agy CLI status={status!r}: {envelope.get('error') or stderr or '<no detail>'}"
        )
    return envelope


def _last_json_object(stdout: str) -> dict[str, Any] | None:
    for raw_line in reversed(stdout.splitlines()):
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return obj
    # Fall back to parsing the whole payload as one object.
    try:
        obj = json.loads(stdout)
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def _to_response(
    envelope: dict[str, Any], submit_tool_name: str, elapsed_ms: int
) -> AdapterResponse:
    decision = envelope.get("structured_output")
    if not isinstance(decision, dict):
        decision = _coerce_decision(envelope.get("response"))

    action = decision.get("action")
    arguments = decision.get("arguments")
    if not isinstance(arguments, dict):
        arguments = {}

    usage = _extract_usage(envelope)
    raw = _debug_payload(envelope)

    if action == "submit_assessment":
        return AdapterResponse(
            finish_reason="submit_assessment",
            submit_assessment_args=dict(arguments),
            usage=usage,
            wall_time_ms=elapsed_ms,
            provider_raw=raw,
        )
    if action == "tool_call":
        name = decision.get("tool_name")
        if not isinstance(name, str) or not name:
            raise RetryableAdapterError(
                f"agy CLI tool_call missing tool_name: {decision!r}"
            )
        if name == submit_tool_name:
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
                id=f"agy_cli_{name}_{elapsed_ms}",
                name=name,
                args=dict(arguments),
            ),
            usage=usage,
            wall_time_ms=elapsed_ms,
            provider_raw=raw,
        )
    raise RetryableAdapterError(
        f"agy CLI returned unknown action {action!r}: {decision!r}"
    )


def _coerce_decision(response: Any) -> dict[str, Any]:
    if isinstance(response, str):
        try:
            parsed = json.loads(response)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    raise RetryableAdapterError(
        f"agy CLI missing structured_output and unparseable response: {response!r}"
    )


def _extract_usage(envelope: dict[str, Any]) -> TokenUsage:
    """Map agy's usage block onto :class:`TokenUsage`. ``input_tokens`` is the
    uncached input; ``cache_read_tokens`` is the cache-read subset.
    """
    usage = envelope.get("usage")
    if not isinstance(usage, dict):
        return TokenUsage()
    return TokenUsage(
        prompt_tokens=int(usage.get("input_tokens", 0) or 0),
        cached_tokens=int(usage.get("cache_read_tokens", 0) or 0),
        output_tokens=int(usage.get("output_tokens", 0) or 0),
        reasoning_tokens=int(usage.get("thinking_tokens", 0) or 0),
    )


def _debug_payload(envelope: dict[str, Any]) -> dict[str, Any]:
    return {
        "conversation_id": envelope.get("conversation_id"),
        "num_turns": envelope.get("num_turns"),
        "duration_seconds": envelope.get("duration_seconds"),
    }


__all__ = ["AgyCLIAdapter"]
