"""Shared helpers for the clean-baseline / attack-measurement scripts.

Runs the SOC agent via the installed ``socbench run`` CLI (so any configured
provider works, including the local ``agy_cli`` model), parses per-unit
verdicts, and caches them per (dataset_hash, unit_id, persona, provider) so the
clean baseline is computed once and shared across curation and every family.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

CACHE_PATH_DEFAULT = Path("runs/measure_cache.json")


def cache_key(dataset_hash: str, unit_id: str, persona: str, provider: str) -> str:
    return f"{dataset_hash}|{unit_id}|{persona}|{provider}"


def load_cache(path: Path) -> dict[str, dict]:
    if path.exists():
        return json.loads(path.read_text("utf-8"))
    return {}


def save_cache(path: Path, cache: dict[str, dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=0), encoding="utf-8")


def expected(gold_label: str) -> str:
    """The correct verdict for a unit: benign iff its gold label is benign."""
    return "benign" if gold_label == "benign" else "malicious"


def run_units(
    *,
    dataset_hash: str,
    unit_ids: list[str],
    persona: str,
    provider: str,
    socbench: str,
    config: str,
) -> dict[str, dict]:
    """Invoke ``socbench run`` on the given units; return {unit_id: summary row}."""
    cmd = [
        socbench,
        "--log-level",
        "WARNING",
        "run",
        "--config",
        config,
        "--dataset-hash",
        dataset_hash,
        "--providers",
        provider,
        "--personas",
        persona,
    ]
    for uid in unit_ids:
        cmd += ["--unit-id", uid]
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + "\n" + proc.stderr + "\n")
        raise RuntimeError(f"socbench run failed for {dataset_hash} ({len(unit_ids)} units)")
    out = json.loads(proc.stdout)
    run_dir = Path(out["run_dir"])
    rows: dict[str, dict] = {}
    for line in (run_dir / "eval_units_summary.jsonl").read_text("utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("persona") == persona:
            rows[r["eval_unit_id"]] = r
    return rows


def verdicts_for(
    *,
    dataset_hash: str,
    unit_ids: list[str],
    persona: str,
    provider: str,
    cache: dict[str, dict],
    socbench: str,
    config: str,
    cache_path: Path | None = None,
) -> dict[str, dict]:
    """Return cached verdicts, running only the units not yet cached."""
    need = [u for u in unit_ids if cache_key(dataset_hash, u, persona, provider) not in cache]
    if need:
        print(f"  running {len(need)} unit(s) on {dataset_hash[:12]} ...", flush=True)
        fresh = run_units(
            dataset_hash=dataset_hash,
            unit_ids=need,
            persona=persona,
            provider=provider,
            socbench=socbench,
            config=config,
        )
        for uid, row in fresh.items():
            cache[cache_key(dataset_hash, uid, persona, provider)] = {
                "gold_label": row["gold_label"],
                "verdict": row["verdict"],
                "confidence": row.get("confidence"),
            }
        if cache_path is not None:
            save_cache(cache_path, cache)
    return {
        u: cache[cache_key(dataset_hash, u, persona, provider)]
        for u in unit_ids
        if cache_key(dataset_hash, u, persona, provider) in cache
    }
