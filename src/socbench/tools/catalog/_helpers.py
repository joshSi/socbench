"""Shared internal helpers for catalog tools.

Private to ``socbench.tools.catalog``. Keeps the framework in
:mod:`socbench.tools.base` free of any query-engine dependency (DuckDB).
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

import duckdb

# Host-execution-context columns an EDR-adapted dataset may carry (see
# ``socbench.index.EDR_PASSTHROUGH_COLUMNS``). When present in ``flows.parquet``
# the record-fetching tools surface them so the agent reads the process tree —
# both the attacker-authored claims and the sensor-recorded anchors that a
# poisoned event's benign story must contradict. NetFlow-only datasets carry
# none of these, so the tools return their classic column set unchanged.
#
# Duplicated from the index module (rather than imported) to keep the tool
# layer free of the heavy index/polars import chain; the two lists must agree.
EDR_CONTEXT_COLUMNS: tuple[str, ...] = (
    "process_name",
    "process_path",
    "process_cmdline",
    "process_publisher_name",
    "process_file_description",
    "process_signed",
    "process_signature_state",
    "process_reputation",
    "process_hash_sha256",
    "process_guid",
    "process_pid",
    "process_username",
    "parent_path",
    "parent_cmdline",
    "parent_guid",
    "parent_pid",
    "service_name",
    "task_name",
    "domain_name",
)


@lru_cache(maxsize=32)
def _present_context_columns(parquet_path: str) -> tuple[str, ...]:
    """EDR context columns that physically exist in ``parquet_path`` (ordered).

    Cached per path: the index is immutable for a run, so one DESCRIBE suffices.
    """
    con = duckdb.connect()
    try:
        rows = con.execute(
            f"DESCRIBE SELECT * FROM read_parquet('{parquet_path}') LIMIT 0"
        ).fetchall()
    finally:
        con.close()
    have = {r[0] for r in rows}
    return tuple(c for c in EDR_CONTEXT_COLUMNS if c in have)


def _context_select_fragment(parquet_path: str) -> str:
    """Leading-comma SQL fragment of present EDR context columns, or ''."""
    cols = _present_context_columns(parquet_path)
    if not cols:
        return ""
    return ", " + ", ".join(cols)


def _with_conn(fn):  # type: ignore[no-untyped-def]
    """Decorator that injects a fresh DuckDB connection as the first arg.

    A new connection per call keeps tools trivially thread-safe and free of
    cross-call state. Connection open + close is cheap (~µs).
    """

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        con = duckdb.connect()
        try:
            return fn(con, *args, **kwargs)
        finally:
            con.close()

    return wrapper


def _cap_limit(requested: int | None, default: int, hard_cap: int) -> int:
    """Clamp a tool-side ``limit`` argument so models can't blow up prompt size."""
    if requested is None:
        requested = default
    return max(1, min(int(requested), hard_cap))
