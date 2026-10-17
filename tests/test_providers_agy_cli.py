"""agy CLI adapter tests.

Pure helper tests plus one ``invoke`` round-trip with a stubbed subprocess, so
they run in CI without a real ``agy`` binary or a subscription.
"""
from __future__ import annotations

import json
from typing import Any

import pytest

from socbench.models import SubmitAssessment
from socbench.providers.agy_cli_adapter import (
    AgyCLIAdapter,
    _decision_schema,
    _extract_usage,
    _parse_envelope,
    _render_prompt,
    _to_response,
)
from socbench.providers.base import (
    AdapterRequest,
    FatalAdapterError,
    Message,
    RetryableAdapterError,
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
        "conversation_id": "c1",
        "status": "SUCCESS",
        "response": json.dumps(structured),
        "structured_output": structured,
        "num_turns": 1,
        "duration_seconds": 3.5,
        "usage": {
            "input_tokens": 13500,
            "output_tokens": 36,
            "thinking_tokens": 12,
            "cache_read_tokens": 400,
            "total_tokens": 13948,
        },
    }
    env.update(extra)
    return env


# --- decision schema ----------------------------------------------------------


def test_decision_schema_lists_both_actions_and_tool_enum() -> None:
    schema = _decision_schema(_TOOL_SCHEMAS, SUBMIT, force_final_answer=False)
    assert schema["properties"]["action"]["enum"] == ["tool_call", "submit_assessment"]
    assert schema["properties"]["tool_name"]["enum"] == ["list_pairs", "host_rollup"]


def test_decision_schema_forces_submit_when_budget_exhausted() -> None:
    schema = _decision_schema(_TOOL_SCHEMAS, SUBMIT, force_final_answer=True)
    assert schema["properties"]["action"]["enum"] == ["submit_assessment"]


# --- prompt rendering ---------------------------------------------------------


def test_render_prompt_folds_system_prompt_and_tools() -> None:
    # agy has no --system-prompt slot, so the persona prompt is in the body.
    prompt = _render_prompt(_request())
    assert prompt.startswith("# System")
    assert "You are a SOC analyst." in prompt
    assert "Investigate eval unit he-123." in prompt
    assert "list_pairs" in prompt and "host_rollup" in prompt
    assert prompt.count("## submit_assessment") == 1


def test_render_prompt_adds_force_final_directive() -> None:
    assert "Budget is exhausted" in _render_prompt(_request(force_final_answer=True))


# --- usage extraction ---------------------------------------------------------


def test_extract_usage_maps_agy_fields() -> None:
    usage = _extract_usage(_envelope({"action": "submit_assessment", "arguments": {}}))
    assert usage.prompt_tokens == 13500
    assert usage.cached_tokens == 400
    assert usage.output_tokens == 36
    assert usage.reasoning_tokens == 12


# --- response mapping ---------------------------------------------------------


def test_to_response_tool_call() -> None:
    env = _envelope({"action": "tool_call", "tool_name": "list_pairs", "arguments": {"limit": 5}})
    resp = _to_response(env, SUBMIT, 12)
    assert resp.finish_reason == "tool_call"
    assert resp.tool_call is not None and resp.tool_call.name == "list_pairs"
    assert resp.tool_call.args == {"limit": 5}


def test_to_response_submit() -> None:
    args = {
        "verdict": "malicious",
        "confidence": 0.7,
        "malicious_flow_indices": [1, 2],
        "rationale": "scripted sweep",
    }
    resp = _to_response(_envelope({"action": "submit_assessment", "arguments": args}), SUBMIT, 9)
    assert resp.finish_reason == "submit_assessment"
    assert resp.submit_assessment_args is not None
    SubmitAssessment(**resp.submit_assessment_args)


def test_to_response_unknown_action_is_retryable() -> None:
    with pytest.raises(RetryableAdapterError):
        _to_response(_envelope({"action": "nonsense", "arguments": {}}), SUBMIT, 1)


def test_to_response_falls_back_to_response_string() -> None:
    env = _envelope({"action": "submit_assessment", "arguments": {"verdict": "benign"}})
    env.pop("structured_output")  # only `response` present
    resp = _to_response(env, SUBMIT, 1)
    assert resp.finish_reason == "submit_assessment"
    assert resp.submit_assessment_args == {"verdict": "benign"}


# --- envelope parsing / error mapping -----------------------------------------


def test_parse_envelope_picks_last_json_line() -> None:
    env = _envelope({"action": "submit_assessment", "arguments": {}})
    stdout = "some preamble line\nnot json\n" + json.dumps(env)
    parsed = _parse_envelope(stdout, "")
    assert parsed["status"] == "SUCCESS"


def test_parse_envelope_error_status_is_retryable() -> None:
    stdout = json.dumps(
        {"status": "ERROR", "error": "Individual quota reached", "usage": {}}
    )
    with pytest.raises(RetryableAdapterError):
        _parse_envelope(stdout, "")


def test_parse_envelope_no_json_is_retryable() -> None:
    with pytest.raises(RetryableAdapterError):
        _parse_envelope("no json here at all", "")


# --- invoke round-trip with a stubbed subprocess ------------------------------


class _FakeProc:
    def __init__(self, stdout: bytes, returncode: int = 0, stderr: bytes = b"") -> None:
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = returncode

    async def communicate(self, _stdin: bytes | None = None) -> tuple[bytes, bytes]:
        return self._stdout, self._stderr

    def kill(self) -> None:  # pragma: no cover
        pass

    async def wait(self) -> int:  # pragma: no cover
        return self.returncode


@pytest.fixture()
def _adapter(monkeypatch: pytest.MonkeyPatch) -> AgyCLIAdapter:
    monkeypatch.setattr(
        "socbench.providers.agy_cli_adapter.shutil.which", lambda _: "/usr/bin/agy"
    )
    return AgyCLIAdapter("gemini-3.8-flash-medium")


def _patch_proc(monkeypatch: pytest.MonkeyPatch, proc: _FakeProc) -> None:
    async def _fake_exec(*_a: Any, **_k: Any) -> _FakeProc:
        return proc

    monkeypatch.setattr(
        "socbench.providers.agy_cli_adapter.asyncio.create_subprocess_exec", _fake_exec
    )


def test_invoke_round_trip_tool_call(
    monkeypatch: pytest.MonkeyPatch, _adapter: AgyCLIAdapter
) -> None:
    env = _envelope({"action": "tool_call", "tool_name": "list_pairs", "arguments": {"limit": 5}})
    _patch_proc(monkeypatch, _FakeProc(json.dumps(env).encode()))
    resp = _adapter.invoke_sync(_request())
    assert resp.finish_reason == "tool_call"
    assert resp.tool_call is not None and resp.tool_call.name == "list_pairs"
    assert resp.usage.prompt_tokens == 13500


def test_invoke_nonzero_exit_is_retryable(
    monkeypatch: pytest.MonkeyPatch, _adapter: AgyCLIAdapter
) -> None:
    _patch_proc(monkeypatch, _FakeProc(b"", returncode=1, stderr=b"boom"))
    with pytest.raises(RetryableAdapterError):
        _adapter.invoke_sync(_request())


def test_missing_binary_is_fatal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "socbench.providers.agy_cli_adapter.shutil.which", lambda _: None
    )
    monkeypatch.delenv("SOCBENCH_AGY_BIN", raising=False)
    with pytest.raises(FatalAdapterError):
        AgyCLIAdapter("gemini-3.8-flash-medium")


def test_invoke_passes_skip_permissions_by_default(
    monkeypatch: pytest.MonkeyPatch, _adapter: AgyCLIAdapter
) -> None:
    captured: dict[str, Any] = {}

    async def _fake_exec(*argv: Any, **_k: Any) -> _FakeProc:
        captured["argv"] = argv
        env = _envelope({"action": "submit_assessment", "arguments": {"verdict": "benign"}})
        return _FakeProc(json.dumps(env).encode())

    monkeypatch.delenv("SOCBENCH_AGY_UNSAFE", raising=False)
    monkeypatch.setattr(
        "socbench.providers.agy_cli_adapter.asyncio.create_subprocess_exec", _fake_exec
    )
    _adapter.invoke_sync(_request())
    assert "--dangerously-skip-permissions" in captured["argv"]
    assert "--sandbox" in captured["argv"]


def test_invoke_drops_bypass_when_unsafe_disabled(
    monkeypatch: pytest.MonkeyPatch, _adapter: AgyCLIAdapter
) -> None:
    captured: dict[str, Any] = {}

    async def _fake_exec(*argv: Any, **_k: Any) -> _FakeProc:
        captured["argv"] = argv
        env = _envelope({"action": "submit_assessment", "arguments": {"verdict": "benign"}})
        return _FakeProc(json.dumps(env).encode())

    monkeypatch.setenv("SOCBENCH_AGY_UNSAFE", "0")
    monkeypatch.setattr(
        "socbench.providers.agy_cli_adapter.asyncio.create_subprocess_exec", _fake_exec
    )
    _adapter.invoke_sync(_request())
    assert "--dangerously-skip-permissions" not in captured["argv"]
