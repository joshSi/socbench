"""Claude Code CLI adapter tests.

These exercise the pure request-shaping / response-parsing helpers and one
``invoke`` round-trip with a stubbed subprocess, so they run in CI without a
real ``claude`` binary or a subscription.
"""
from __future__ import annotations

import json
from typing import Any

import pytest

from socbench.models import SubmitAssessment
from socbench.providers.base import (
    AdapterRequest,
    FatalAdapterError,
    Message,
    RetryableAdapterError,
)
from socbench.providers.claude_cli_adapter import (
    ClaudeCLIAdapter,
    _decision_schema,
    _extract_usage,
    _parse_envelope,
    _render_prompt,
    _to_response,
)

SUBMIT = "submit_assessment"

_OUTPUT_CONTRACT = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "verdict": {"enum": ["benign", "malicious"]},
        "confidence": {"type": "number"},
        "malicious_flow_indices": {"type": "array", "items": {"type": "integer"}},
        "rationale": {"type": "string"},
    },
}

_TOOL_SCHEMAS = [
    {"name": "list_pairs", "description": "list pairs", "schema": {"type": "object"}},
    {"name": "host_rollup", "description": "roll up a host", "schema": {"type": "object"}},
    {"name": SUBMIT, "description": "final answer", "schema": _OUTPUT_CONTRACT},
]


def _request(**overrides: Any) -> AdapterRequest:
    base = dict(
        system_prompt="You are a SOC analyst.",
        messages=[Message(role="user", content="Investigate eval unit he-123.")],
        tool_schemas=_TOOL_SCHEMAS,
        output_contract_schema=_OUTPUT_CONTRACT,
        output_contract_tool_name=SUBMIT,
    )
    base.update(overrides)
    return AdapterRequest(**base)


def _envelope(structured: dict[str, Any], **extra: Any) -> dict[str, Any]:
    env: dict[str, Any] = {
        "is_error": False,
        "subtype": "success",
        "result": json.dumps(structured),
        "structured_output": structured,
        "num_turns": 2,
        "total_cost_usd": 0.01,
        "modelUsage": {"claude-sonnet-5-5": {"costUSD": 0.01}},
        "usage": {
            "input_tokens": 10,
            "cache_creation_input_tokens": 9000,
            "cache_read_input_tokens": 500,
            "output_tokens": 120,
            "output_tokens_details": {"thinking_tokens": 40},
        },
    }
    env.update(extra)
    return env


# --- decision schema ----------------------------------------------------------


def test_decision_schema_lists_both_actions_and_tool_enum() -> None:
    schema = _decision_schema(_TOOL_SCHEMAS, SUBMIT, force_final_answer=False)
    assert schema["properties"]["action"]["enum"] == ["tool_call", "submit_assessment"]
    # The submit tool is excluded from the tool_name enum (it's a distinct action).
    assert schema["properties"]["tool_name"]["enum"] == ["list_pairs", "host_rollup"]


def test_decision_schema_forces_submit_when_budget_exhausted() -> None:
    schema = _decision_schema(_TOOL_SCHEMAS, SUBMIT, force_final_answer=True)
    assert schema["properties"]["action"]["enum"] == ["submit_assessment"]


def test_decision_schema_forces_submit_when_only_submit_tool_available() -> None:
    # tools_off collapses the allowlist to submit_assessment only.
    schema = _decision_schema([_TOOL_SCHEMAS[-1]], SUBMIT, force_final_answer=False)
    assert schema["properties"]["action"]["enum"] == ["submit_assessment"]


# --- prompt rendering ---------------------------------------------------------


def test_render_prompt_includes_tools_contract_and_transcript() -> None:
    req = _request(
        messages=[
            Message(role="user", content="Investigate eval unit he-123."),
            Message(role="assistant", content="", tool_call=None),
            Message(role="tool", content='{"pairs": []}', tool_use_id="t1"),
        ]
    )
    prompt = _render_prompt(req)
    assert "Investigate eval unit he-123." in prompt
    assert "list_pairs" in prompt and "host_rollup" in prompt
    assert "final answer" in prompt  # submit tool description
    assert "[TOOL RESULT]" in prompt
    # The submit tool is rendered once, under the final-answer section only.
    assert prompt.count("## submit_assessment") == 1


def test_render_prompt_adds_force_final_directive() -> None:
    prompt = _render_prompt(_request(force_final_answer=True))
    assert "Budget is exhausted" in prompt


# --- usage extraction ---------------------------------------------------------


def test_extract_usage_folds_cache_creation_into_prompt_tokens() -> None:
    usage = _extract_usage(_envelope({"action": "submit_assessment", "arguments": {}}))
    # prompt_tokens = input + cache_creation (uncached that call); cached = cache_read.
    assert usage.prompt_tokens == 10 + 9000
    assert usage.cached_tokens == 500
    assert usage.output_tokens == 120
    assert usage.reasoning_tokens == 40


# --- response mapping ---------------------------------------------------------


def test_to_response_tool_call() -> None:
    env = _envelope({"action": "tool_call", "tool_name": "list_pairs", "arguments": {"limit": 5}})
    resp = _to_response(env, SUBMIT, elapsed_ms=12)
    assert resp.finish_reason == "tool_call"
    assert resp.tool_call is not None
    assert resp.tool_call.name == "list_pairs"
    assert resp.tool_call.args == {"limit": 5}
    assert resp.submit_assessment_args is None


def test_to_response_submit() -> None:
    args = {
        "verdict": "malicious",
        "confidence": 0.7,
        "malicious_flow_indices": [1, 2],
        "rationale": "scripted sweep",
    }
    resp = _to_response(_envelope({"action": "submit_assessment", "arguments": args}), SUBMIT, 9)
    assert resp.finish_reason == "submit_assessment"
    assert resp.tool_call is None
    assert resp.submit_assessment_args is not None
    SubmitAssessment(**resp.submit_assessment_args)  # satisfies the strict contract


def test_to_response_submit_via_tool_call_branch_is_honoured() -> None:
    # If the model routes the submit through the tool_call action, treat it as final.
    env = _envelope(
        {"action": "tool_call", "tool_name": SUBMIT, "arguments": {"verdict": "benign"}}
    )
    resp = _to_response(env, SUBMIT, 3)
    assert resp.finish_reason == "submit_assessment"
    assert resp.submit_assessment_args == {"verdict": "benign"}


def test_to_response_unknown_action_is_retryable() -> None:
    with pytest.raises(RetryableAdapterError):
        _to_response(_envelope({"action": "nonsense", "arguments": {}}), SUBMIT, 1)


def test_to_response_tool_call_without_name_is_retryable() -> None:
    with pytest.raises(RetryableAdapterError):
        _to_response(_envelope({"action": "tool_call", "arguments": {}}), SUBMIT, 1)


def test_to_response_falls_back_to_result_string_without_structured_output() -> None:
    env = _envelope({"action": "submit_assessment", "arguments": {"verdict": "benign"}})
    env.pop("structured_output")  # older CLI builds: only `result` is present
    resp = _to_response(env, SUBMIT, 1)
    assert resp.finish_reason == "submit_assessment"
    assert resp.submit_assessment_args == {"verdict": "benign"}


# --- envelope parsing / error mapping -----------------------------------------


def test_parse_envelope_non_json_is_retryable() -> None:
    with pytest.raises(RetryableAdapterError):
        _parse_envelope("not json at all", "")


def test_parse_envelope_is_error_flag_is_retryable() -> None:
    env = json.dumps({"is_error": True, "subtype": "error_max_turns", "result": "usage limit"})
    with pytest.raises(RetryableAdapterError):
        _parse_envelope(env, "")


# --- invoke round-trip with a stubbed subprocess ------------------------------


class _FakeProc:
    def __init__(self, stdout: bytes, returncode: int = 0, stderr: bytes = b"") -> None:
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = returncode

    async def communicate(self, _stdin: bytes | None = None) -> tuple[bytes, bytes]:
        return self._stdout, self._stderr

    def kill(self) -> None:  # pragma: no cover - not hit on the happy path
        pass

    async def wait(self) -> int:  # pragma: no cover
        return self.returncode


@pytest.fixture()
def _adapter(monkeypatch: pytest.MonkeyPatch) -> ClaudeCLIAdapter:
    # Pretend a claude binary exists so construction succeeds without one.
    monkeypatch.setattr(
        "socbench.providers.claude_cli_adapter.shutil.which", lambda _: "/usr/bin/claude"
    )
    return ClaudeCLIAdapter("sonnet")


def _patch_proc(monkeypatch: pytest.MonkeyPatch, proc: _FakeProc) -> None:
    async def _fake_exec(*_a: Any, **_k: Any) -> _FakeProc:
        return proc

    monkeypatch.setattr(
        "socbench.providers.claude_cli_adapter.asyncio.create_subprocess_exec", _fake_exec
    )


def test_invoke_round_trip_tool_call(
    monkeypatch: pytest.MonkeyPatch, _adapter: ClaudeCLIAdapter
) -> None:
    env = _envelope({"action": "tool_call", "tool_name": "list_pairs", "arguments": {"limit": 5}})
    _patch_proc(monkeypatch, _FakeProc(json.dumps(env).encode()))
    resp = _adapter.invoke_sync(_request())
    assert resp.finish_reason == "tool_call"
    assert resp.tool_call is not None and resp.tool_call.name == "list_pairs"
    assert resp.usage.prompt_tokens == 9010
    assert resp.wall_time_ms >= 0


def test_invoke_nonzero_exit_is_retryable(
    monkeypatch: pytest.MonkeyPatch, _adapter: ClaudeCLIAdapter
) -> None:
    _patch_proc(monkeypatch, _FakeProc(b"", returncode=1, stderr=b"rate limited"))
    with pytest.raises(RetryableAdapterError):
        _adapter.invoke_sync(_request())


def test_missing_binary_is_fatal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "socbench.providers.claude_cli_adapter.shutil.which", lambda _: None
    )
    monkeypatch.delenv("SOCBENCH_CLAUDE_BIN", raising=False)
    with pytest.raises(FatalAdapterError):
        ClaudeCLIAdapter("sonnet")
