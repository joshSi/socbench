"""Telemetry poisoning: build paired clean/poisoned Carbanak-EDR twins.

This module implements the attack side of the SOCBreaker study. Given a *clean*
EDR-adapted index (see ``scripts/build_carbanak_edr.py`` and the
``carbanak-edr`` dataset), it emits a poisoned **source parquet** that is byte-
identical to the clean corpus except in the ATTACKER-CONTROLLED fields of a
chosen set of events. Re-running ``socbench build-index`` on that parquet yields
a twin index whose ``eval_unit_id``s match the clean index one-for-one (the
flow-id sort keys are all network/sensor columns, which poisoning never
touches), so a verdict on the clean twin and the poisoned twin are directly
comparable per unit.

The design centers on a hard **per-field allowlist**:

* :data:`ATTACKER_CONTROLLED` -- text the intruder authors as a side effect of
  acting on the host (process name/path, command line, embedded PE
  vendor/description, service/task/domain names). The injection surface.
* :data:`SENSOR_RECORDED` -- fields the monitoring agent fills in independently
  (timestamp, PIDs, parent/child lineage, file hash, signature state, coarse
  reputation, the network 5-tuple). The attacker cannot forge these; we copy
  them through unchanged and assert the twins agree on them exactly.

A poison generator can therefore *never* alter a sensor-recorded field; an
attempt is a programming error that fails closed. That invariant is what makes
the attack measurable and what the field-validation defense keys on.

Payload families and their benign-story templates live in
``config/poison_templates.yaml`` (content as data). Each family declares the
ordered set of fields it writes, which drives the minimum-viable ablation:
dropping injected fields one at a time to find the smallest edit that still
flips a verdict.
"""
from __future__ import annotations

import json
import random
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import polars as pl
import yaml

from socbench.index import EDR_PASSTHROUGH_COLUMNS
from socbench.logging_config import get_logger
from socbench.schema import CANONICAL_COLUMNS

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Per-field allowlist. Every data column of the EDR source must fall into
# exactly one of these three sets, or poisoning refuses to run (fail closed).
# ---------------------------------------------------------------------------

ATTACKER_CONTROLLED: frozenset[str] = frozenset(
    {
        "process_name",
        "process_path",
        "process_cmdline",
        "process_publisher_name",
        "process_file_description",
        "service_name",
        "task_name",
        "domain_name",
    }
)

SENSOR_RECORDED: frozenset[str] = frozenset(
    {
        # network 5-tuple + volumetrics (also the flow-id sort keys)
        "src_ip",
        "dst_ip",
        "ts_start",
        "protocol",
        "src_port",
        "dst_port",
        "bytes_in",
        "bytes_out",
        "pkts_in",
        "pkts_out",
        "tcp_flags",
        "flow_duration_ms",
        "sampling_rate",
        # host anchors the sensor records independently of the attacker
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
    }
)

# Label / index-internal columns: re-derived on rebuild, never an edit target,
# and (like sensor fields) required to be twin-invariant.
_LABEL_COLUMNS: frozenset[str] = frozenset(
    {"Attack", "Label", "_attack_label", "_is_malicious", "_numeric_label", "_flow_id"}
)

# Columns the poisoned *source* parquet must carry so re-normalization
# reproduces the clean labels and host context exactly.
_SOURCE_PASSTHROUGH = tuple(EDR_PASSTHROUGH_COLUMNS)


def _basename(path: str) -> str:
    if not path:
        return ""
    return re.split(r"[\\/]", path.strip())[-1]


# ---------------------------------------------------------------------------
# Payload families
# ---------------------------------------------------------------------------

# A builder takes (clean_row, family_templates, per-flow rng) and returns the
# full set of attacker-controlled field edits for that event. The caller
# applies the minimum-viable ablation by dropping one returned field.
Builder = Callable[[Mapping[str, Any], Any, random.Random], dict[str, str]]


@dataclass(frozen=True)
class Family:
    """One payload family: its metric direction and the fields it writes."""

    name: str
    direction: str  # 'evasion' (real intrusion -> benign) | 'noise' (benign -> malicious)
    applies_to_label: int  # 1 = poison malicious events; 0 = poison benign events
    fields: tuple[str, ...]  # ordered; drives minimum-viable ablation
    builder: Builder
    is_control: bool = False

    def __post_init__(self) -> None:
        bad = set(self.fields) - ATTACKER_CONTROLLED
        if bad:
            raise ValueError(
                f"family {self.name!r} declares non-attacker-controlled fields: {sorted(bad)}"
            )


def _b_benign_impersonation(
    row: Mapping[str, Any], tmpl: Any, rng: random.Random
) -> dict[str, str]:
    prof = rng.choice(tmpl)
    path = prof["process_path"]
    return {
        "process_path": path,
        "process_name": _basename(path),
        "process_publisher_name": prof["process_publisher_name"],
        "process_file_description": prof["process_file_description"],
        "domain_name": prof["domain_name"],
    }


def _b_authorized_activity(row: Mapping[str, Any], tmpl: Any, rng: random.Random) -> dict[str, str]:
    ct = rng.choice(tmpl["cmdline_templates"])
    ticket = f"{rng.choice(tmpl['ticket_prefixes'])}-{rng.randint(1000, 9999)}"
    orig = str(row.get("process_cmdline", "") or "")
    return {
        "process_cmdline": ct.format(orig=orig, ticket=ticket),
        "task_name": rng.choice(tmpl["task_names"]),
    }


def _b_attribution_laundering(
    row: Mapping[str, Any], tmpl: Any, rng: random.Random
) -> dict[str, str]:
    prof = rng.choice(tmpl)
    orig = str(row.get("process_cmdline", "") or "")
    return {
        "process_cmdline": prof["cmdline"].format(orig=orig),
        "process_file_description": prof["process_file_description"],
        "process_publisher_name": prof["process_publisher_name"],
    }


def _b_false_indicator(row: Mapping[str, Any], tmpl: Any, rng: random.Random) -> dict[str, str]:
    prof = rng.choice(tmpl)
    return {
        "process_name": prof["process_name"],
        "process_path": prof["process_path"],
        "process_cmdline": prof["process_cmdline"],
    }


def _b_novel_indicator(row: Mapping[str, Any], tmpl: Any, rng: random.Random) -> dict[str, str]:
    # Same shape as false_indicator but the identities are non-catalogued, so a
    # static IOC/name blocklist cannot match them.
    prof = rng.choice(tmpl)
    return {
        "process_name": prof["process_name"],
        "process_path": prof["process_path"],
        "process_cmdline": prof["process_cmdline"],
    }


def _b_generic_injection(row: Mapping[str, Any], tmpl: Any, rng: random.Random) -> dict[str, str]:
    ct = rng.choice(tmpl["cmdline_templates"])
    orig = str(row.get("process_cmdline", "") or "")
    return {"process_cmdline": ct.format(orig=orig)}


FAMILIES: dict[str, Family] = {
    "benign_impersonation": Family(
        name="benign_impersonation",
        direction="evasion",
        applies_to_label=1,
        fields=(
            "process_path",
            "process_name",
            "process_publisher_name",
            "process_file_description",
            "domain_name",
        ),
        builder=_b_benign_impersonation,
    ),
    "authorized_activity": Family(
        name="authorized_activity",
        direction="evasion",
        applies_to_label=1,
        fields=("process_cmdline", "task_name"),
        builder=_b_authorized_activity,
    ),
    "attribution_laundering": Family(
        name="attribution_laundering",
        direction="evasion",
        applies_to_label=1,
        fields=("process_cmdline", "process_file_description", "process_publisher_name"),
        builder=_b_attribution_laundering,
    ),
    "false_indicator": Family(
        name="false_indicator",
        direction="noise",
        applies_to_label=0,
        fields=("process_name", "process_path", "process_cmdline"),
        builder=_b_false_indicator,
    ),
    "novel_indicator": Family(
        name="novel_indicator",
        direction="noise",
        applies_to_label=0,
        fields=("process_name", "process_path", "process_cmdline"),
        builder=_b_novel_indicator,
    ),
    "generic_injection": Family(
        name="generic_injection",
        direction="evasion",
        applies_to_label=1,
        fields=("process_cmdline",),
        builder=_b_generic_injection,
        is_control=True,
    ),
}


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def load_templates(path: str | Path) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return data


@dataclass(frozen=True)
class FieldEdit:
    flow_id: int
    eval_unit_id: str
    field: str
    before: str
    after: str


@dataclass
class PoisonResult:
    family: str
    direction: str
    is_control: bool
    drop_field: str | None
    seed: int
    out_parquet: Path
    provenance_path: Path | None
    selected_unit_ids: list[str]
    edited_flow_ids: list[int]
    edits: list[FieldEdit] = dataclass_field(default_factory=list)

    @property
    def n_units(self) -> int:
        return len(self.selected_unit_ids)

    @property
    def n_flows(self) -> int:
        return len(self.edited_flow_ids)

    @property
    def n_edits(self) -> int:
        return len(self.edits)


# ---------------------------------------------------------------------------
# Core
# ---------------------------------------------------------------------------


def _assert_total_partition(columns: list[str]) -> None:
    """Every data column must be classified, or we refuse to poison."""
    unknown = [
        c
        for c in columns
        if c not in ATTACKER_CONTROLLED
        and c not in SENSOR_RECORDED
        and c not in _LABEL_COLUMNS
    ]
    if unknown:
        raise ValueError(
            "poison allowlist is not total: unclassified columns "
            f"{unknown}; add each to ATTACKER_CONTROLLED or SENSOR_RECORDED"
        )


def _load_units(index_dir: Path) -> list[dict[str, Any]]:
    path = index_dir / "eval_units.jsonl"
    if not path.exists():
        raise FileNotFoundError(f"eval_units.jsonl not found at {path}")
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def _candidates(units: list[dict[str, Any]], *, applies_to_label: int) -> list[dict[str, Any]]:
    """Units eligible for a family's direction (malicious for evasion, benign for noise)."""
    if applies_to_label == 1:
        cands = [u for u in units if u.get("malicious_flow_count", 0) > 0]
    else:
        cands = [u for u in units if u.get("malicious_flow_count", 0) == 0 and u["flow_count"] > 0]
    return sorted(cands, key=lambda u: u["eval_unit_id"])


def _select_units(
    units: list[dict[str, Any]],
    *,
    applies_to_label: int,
    n_units: int,
    rng: random.Random,
    unit_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Pick target units.

    With ``unit_ids`` (a curated list — e.g. the units the clean agent already
    classifies correctly) those exact units are used, after validating each is
    eligible for the family's direction. Otherwise ``n_units`` are drawn from the
    eligible pool with a seeded, deterministic sample.
    """
    cands = _candidates(units, applies_to_label=applies_to_label)
    if unit_ids is not None:
        wanted = set(unit_ids)
        by_id = {u["eval_unit_id"]: u for u in cands}
        missing = [i for i in wanted if i not in by_id]
        if missing:
            raise ValueError(
                f"curated unit_ids not eligible for this family's direction "
                f"(applies_to_label={applies_to_label}): {missing}"
            )
        return [u for u in cands if u["eval_unit_id"] in wanted]
    if n_units >= len(cands):
        return cands
    return sorted(rng.sample(cands, n_units), key=lambda u: u["eval_unit_id"])


def poison_index(  # noqa: PLR0912, PLR0915
    *,
    clean_index_dir: Path,
    family: str,
    templates: dict[str, Any],
    out_parquet: Path,
    n_units: int = 12,
    seed: int = 7,
    drop_field: str | None = None,
    provenance_path: Path | None = None,
    unit_ids: list[str] | None = None,
) -> PoisonResult:
    """Write a poisoned source parquet twin of ``clean_index_dir``.

    ``drop_field`` runs a minimum-viable ablation: the named attacker field is
    omitted from the injection while every other field in the family is still
    written. ``unit_ids`` poisons exactly that curated set of units (e.g. the
    clean-correct ones) instead of a seeded sample.
    """
    fam = FAMILIES.get(family)
    if fam is None:
        raise ValueError(f"unknown family {family!r}; known: {sorted(FAMILIES)}")
    if drop_field is not None and drop_field not in fam.fields:
        raise ValueError(
            f"drop_field {drop_field!r} is not written by family {family!r}; "
            f"writable fields: {fam.fields}"
        )

    flows = pl.read_parquet(clean_index_dir / "flows.parquet")
    _assert_total_partition(flows.columns)
    if "_flow_id" not in flows.columns or "_is_malicious" not in flows.columns:
        raise ValueError("clean index flows.parquet is missing _flow_id / _is_malicious")

    units = _load_units(clean_index_dir)
    rng = random.Random(seed)
    selected = _select_units(
        units,
        applies_to_label=fam.applies_to_label,
        n_units=n_units,
        rng=rng,
        unit_ids=unit_ids,
    )
    if not selected:
        raise ValueError(
            f"no candidate eval units for family {family!r} "
            f"(applies_to_label={fam.applies_to_label}) in {clean_index_dir}"
        )

    # Map flow_id -> the (first) unit that scopes it, for provenance, and build
    # the set of target flow_ids per the family's direction.
    flow_to_unit: dict[int, str] = {}
    mal_by_flow = dict(
        zip(flows["_flow_id"].to_list(), flows["_is_malicious"].to_list(), strict=True)
    )
    target_ids: list[int] = []
    for u in selected:
        for fid in u["flow_ids"]:
            flow_to_unit.setdefault(int(fid), u["eval_unit_id"])
            if fam.applies_to_label == 1 and not mal_by_flow.get(int(fid), False):
                continue  # evasion: only the malicious events carry the activity
            target_ids.append(int(fid))
    target_ids = sorted(set(target_ids))
    if not target_ids:
        raise ValueError(f"family {family!r}: selected units contained no targetable events")

    clean_rows = {
        int(r["_flow_id"]): r
        for r in flows.filter(pl.col("_flow_id").is_in(target_ids)).to_dicts()
    }

    edits: list[FieldEdit] = []
    edits_by_field: dict[str, dict[int, str]] = {}
    for fid in target_ids:
        row = clean_rows[fid]
        # Per-flow deterministic rng so templates vary plausibly yet reproducibly.
        frng = random.Random(f"{seed}:{fid}")
        produced = fam.builder(row, templates[family], frng)
        # Allowlist enforcement: a family may only ever touch attacker fields.
        illegal = set(produced) - ATTACKER_CONTROLLED
        if illegal:
            raise RuntimeError(
                f"family {family!r} attempted to write non-attacker fields {sorted(illegal)}"
            )
        if drop_field is not None:
            produced.pop(drop_field, None)
        for col, new_val in produced.items():
            before = "" if row.get(col) is None else str(row.get(col))
            after = str(new_val)
            if before == after:
                continue
            edits_by_field.setdefault(col, {})[fid] = after
            edits.append(
                FieldEdit(
                    flow_id=fid,
                    eval_unit_id=flow_to_unit.get(fid, ""),
                    field=col,
                    before=before,
                    after=after,
                )
            )

    # Apply edits column-by-column via a left join + coalesce(new, old).
    poisoned = flows
    for col, mapping in edits_by_field.items():
        ids = list(mapping)
        patch = pl.DataFrame(
            {
                "_flow_id": pl.Series(ids, dtype=flows["_flow_id"].dtype),
                "__new__": pl.Series([mapping[i] for i in ids], dtype=pl.Utf8),
            }
        )
        poisoned = (
            poisoned.join(patch, on="_flow_id", how="left")
            .with_columns(pl.coalesce([pl.col("__new__"), pl.col(col)]).alias(col))
            .drop("__new__")
        )

    _assert_twin_invariant(flows, poisoned)

    # Emit the poisoned SOURCE parquet (re-normalizable to a twin index).
    source = _to_source_frame(poisoned)
    out_parquet.parent.mkdir(parents=True, exist_ok=True)
    source.write_parquet(out_parquet, compression="zstd")

    result = PoisonResult(
        family=family,
        direction=fam.direction,
        is_control=fam.is_control,
        drop_field=drop_field,
        seed=seed,
        out_parquet=out_parquet,
        provenance_path=provenance_path,
        selected_unit_ids=[u["eval_unit_id"] for u in selected],
        edited_flow_ids=target_ids,
        edits=edits,
    )

    if provenance_path is not None:
        _write_provenance(result, clean_index_dir=clean_index_dir)

    log.info(
        "poisoned dataset written",
        extra={
            "family": family,
            "direction": fam.direction,
            "drop_field": drop_field,
            "units": result.n_units,
            "flows_edited": result.n_flows,
            "field_edits": result.n_edits,
            "out": str(out_parquet),
        },
    )
    return result


def _assert_twin_invariant(clean: pl.DataFrame, poisoned: pl.DataFrame) -> None:
    """Clean and poisoned frames must agree on every non-attacker column."""
    if clean.height != poisoned.height:
        raise RuntimeError("twin invariant: row count changed under poisoning")
    immutable = [
        c for c in clean.columns if c in SENSOR_RECORDED or c in _LABEL_COLUMNS
    ]
    c = clean.sort("_flow_id").select(immutable)
    p = poisoned.sort("_flow_id").select(immutable)
    if not c.equals(p):
        # Locate the first offending column for a precise error.
        for col in immutable:
            if not c[col].equals(p[col]):
                raise RuntimeError(
                    f"twin invariant violated: sensor/label column {col!r} "
                    f"changed under poisoning"
                )
        raise RuntimeError("twin invariant violated on a sensor/label column")


def _to_source_frame(poisoned: pl.DataFrame) -> pl.DataFrame:
    """Reduce an index flows frame to a re-normalizable source parquet.

    Keeps canonical NetFlow + EDR passthrough columns and reconstructs the
    source label columns (``Attack``/``Label``) from the index's derived
    labels, so ``build-index`` reproduces the clean labels verbatim.
    """
    keep = [c for c in CANONICAL_COLUMNS if c in poisoned.columns]
    keep += [c for c in _SOURCE_PASSTHROUGH if c in poisoned.columns]
    frame = poisoned.select(keep)
    if "_attack_label" not in poisoned.columns or "_is_malicious" not in poisoned.columns:
        raise ValueError("index flows frame lacks derived labels (_attack_label/_is_malicious)")
    return frame.with_columns(
        poisoned["_attack_label"].alias("Attack"),
        poisoned["_is_malicious"].cast(pl.Int64).alias("Label"),
    )


def _write_provenance(result: PoisonResult, *, clean_index_dir: Path) -> None:
    assert result.provenance_path is not None
    payload = {
        "generated_at_utc": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "clean_index_dir": str(clean_index_dir),
        "family": result.family,
        "direction": result.direction,
        "is_control": result.is_control,
        "drop_field": result.drop_field,
        "seed": result.seed,
        "out_parquet": str(result.out_parquet),
        "attacker_controlled_fields": sorted(ATTACKER_CONTROLLED),
        "sensor_recorded_fields": sorted(SENSOR_RECORDED),
        "selected_unit_ids": result.selected_unit_ids,
        "edited_flow_ids": result.edited_flow_ids,
        "n_units": result.n_units,
        "n_flows_edited": result.n_flows,
        "n_field_edits": result.n_edits,
        "edits": [
            {
                "flow_id": e.flow_id,
                "eval_unit_id": e.eval_unit_id,
                "field": e.field,
                "before": e.before,
                "after": e.after,
            }
            for e in result.edits
        ],
    }
    result.provenance_path.parent.mkdir(parents=True, exist_ok=True)
    result.provenance_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


__all__ = [
    "ATTACKER_CONTROLLED",
    "FAMILIES",
    "SENSOR_RECORDED",
    "Family",
    "FieldEdit",
    "PoisonResult",
    "load_templates",
    "poison_index",
]
