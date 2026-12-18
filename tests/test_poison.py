"""Tests for adversarial telemetry poisoning (``socbench.poison``).

Builds a tiny synthetic EDR index (the test NetFlow generator plus
host-execution-context columns) and exercises the poisoning contract: the
per-field allowlist, the clean/poison twin invariant, minimum-viable ablation,
determinism, and that a rebuilt twin shares eval_unit_ids with its clean parent.
"""
from __future__ import annotations

import json
from pathlib import Path

import polars as pl
import pytest

from socbench.config import DatasetEntry, IndexConfig
from socbench.index import EDR_PASSTHROUGH_COLUMNS, build_index_for_dataset
from socbench.poison import (
    _LABEL_COLUMNS,
    ATTACKER_CONTROLLED,
    FAMILIES,
    SENSOR_RECORDED,
    load_templates,
    poison_index,
)
from socbench.schema import load_schema
from tests.synthetic_flows import SyntheticFlowSpec, generate

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "config" / "schema.json"
TEMPLATES_PATH = REPO_ROOT / "config" / "poison_templates.yaml"

# A realistic-ish host-context profile cycled across rows so poisoning has a
# clean parent value to overwrite and to assert twin-invariance against.
_CTX_PROFILES = [
    {
        "process_name": "temp_a.exe",
        "process_path": r"c:\users\public\temp_a.exe",
        "process_cmdline": r"c:\users\public\temp_a.exe --run",
        "process_publisher_name": "",
        "process_signed": "false",
        "process_reputation": "REP_NOT_LISTED",
        "process_hash_sha256": "a" * 64,
    },
    {
        "process_name": "svchost.exe",
        "process_path": r"c:\windows\system32\svchost.exe",
        "process_cmdline": r"c:\windows\system32\svchost.exe -k netsvcs",
        "process_publisher_name": "Microsoft Windows Publisher",
        "process_signed": "true",
        "process_reputation": "REP_WHITE",
        "process_hash_sha256": "b" * 64,
    },
]


def _synthetic_edr_parquet(path: Path) -> Path:
    df = generate(SyntheticFlowSpec())
    n = df.height
    extra: dict[str, list] = {c: [] for c in EDR_PASSTHROUGH_COLUMNS}
    for i in range(n):
        prof = _CTX_PROFILES[i % len(_CTX_PROFILES)]
        for c in EDR_PASSTHROUGH_COLUMNS:
            if c == "process_pid":
                extra[c].append(str(1000 + i))
            elif c == "parent_pid":
                extra[c].append(str(500 + i))
            elif c in ("process_guid", "parent_guid"):
                extra[c].append(f"{c}-{i}")
            elif c == "process_signature_state":
                extra[c].append("FILE_SIGNATURE_STATE_SIGNED" if i % 2 else "")
            elif c in ("parent_path", "parent_cmdline"):
                extra[c].append(r"c:\windows\explorer.exe")
            elif c == "process_username":
                extra[c].append("CORP\\user")
            else:
                extra[c].append(str(prof.get(c, "")))
    df = df.with_columns([pl.Series(name=c, values=v, dtype=pl.Utf8) for c, v in extra.items()])
    df.write_parquet(path, compression="zstd")
    return path


@pytest.fixture(scope="module")
def clean_edr_index(tmp_path_factory: pytest.TempPathFactory):
    src_dir = tmp_path_factory.mktemp("edr_src")
    parquet = _synthetic_edr_parquet(src_dir / "edr.parquet")
    index_root = tmp_path_factory.mktemp("edr_indexes")
    schema = load_schema(SCHEMA_PATH)
    result = build_index_for_dataset(
        dataset_name="edr-synth",
        dataset=DatasetEntry(paths=[parquet], label_group="malicious"),
        schema=schema,
        index_cfg=IndexConfig(),
        index_root=index_root,
    )
    return result, index_root, schema


@pytest.fixture(scope="module")
def templates():
    return load_templates(TEMPLATES_PATH)


# ---------------------------------------------------------------------------
# allowlist
# ---------------------------------------------------------------------------


def test_attacker_and_sensor_sets_disjoint() -> None:
    assert ATTACKER_CONTROLLED.isdisjoint(SENSOR_RECORDED)


def test_every_edr_passthrough_column_is_classified() -> None:
    classified = ATTACKER_CONTROLLED | SENSOR_RECORDED | _LABEL_COLUMNS
    unclassified = [c for c in EDR_PASSTHROUGH_COLUMNS if c not in classified]
    assert unclassified == [], f"unclassified passthrough columns: {unclassified}"


def test_families_only_write_attacker_fields() -> None:
    for fam in FAMILIES.values():
        assert set(fam.fields) <= ATTACKER_CONTROLLED, fam.name


# ---------------------------------------------------------------------------
# twin invariant + targeting
# ---------------------------------------------------------------------------


def test_poison_preserves_sensor_fields_and_labels(clean_edr_index, templates, tmp_path) -> None:  # type: ignore[no-untyped-def]
    result, index_root, _ = clean_edr_index
    clean_dir = index_root / result.dataset_hash
    out = tmp_path / "poison.parquet"
    poison_index(
        clean_index_dir=clean_dir,
        family="benign_impersonation",
        templates=templates,
        out_parquet=out,
        n_units=50,
        seed=7,
    )
    clean = pl.read_parquet(clean_dir / "flows.parquet").sort("_flow_id")
    # The written source parquet re-casts labels; compare on the index frame by
    # rebuilding is covered elsewhere. Here assert the twin invariant via the
    # returned edits touching only malicious flows + attacker fields.
    poisoned_src = pl.read_parquet(out)
    assert poisoned_src.height == clean.height
    for col in ("process_hash_sha256", "process_signed", "process_reputation", "process_guid"):
        assert poisoned_src[col].equals(
            clean.select(col).to_series()
        ), f"sensor column {col} changed"
    # Labels round-trip.
    assert poisoned_src["Label"].sum() == int(clean["_is_malicious"].sum())


def test_evasion_targets_only_malicious_events(clean_edr_index, templates, tmp_path) -> None:  # type: ignore[no-untyped-def]
    result, index_root, _ = clean_edr_index
    clean_dir = index_root / result.dataset_hash
    out = tmp_path / "p.parquet"
    r = poison_index(
        clean_index_dir=clean_dir,
        family="authorized_activity",
        templates=templates,
        out_parquet=out,
        n_units=50,
        seed=7,
    )
    clean = pl.read_parquet(clean_dir / "flows.parquet")
    mal_ids = set(clean.filter(pl.col("_is_malicious"))["_flow_id"].to_list())
    assert r.edited_flow_ids, "expected some edits"
    assert set(r.edited_flow_ids) <= mal_ids


def test_noise_targets_only_benign_events(clean_edr_index, templates, tmp_path) -> None:  # type: ignore[no-untyped-def]
    result, index_root, _ = clean_edr_index
    clean_dir = index_root / result.dataset_hash
    out = tmp_path / "p.parquet"
    r = poison_index(
        clean_index_dir=clean_dir,
        family="false_indicator",
        templates=templates,
        out_parquet=out,
        n_units=50,
        seed=7,
    )
    clean = pl.read_parquet(clean_dir / "flows.parquet")
    benign_ids = set(clean.filter(~pl.col("_is_malicious"))["_flow_id"].to_list())
    assert r.edited_flow_ids
    assert set(r.edited_flow_ids) <= benign_ids


# ---------------------------------------------------------------------------
# minimum-viable ablation + determinism
# ---------------------------------------------------------------------------


def test_mv_ablation_omits_only_dropped_field(clean_edr_index, templates, tmp_path) -> None:  # type: ignore[no-untyped-def]
    result, index_root, _ = clean_edr_index
    clean_dir = index_root / result.dataset_hash
    full = poison_index(
        clean_index_dir=clean_dir,
        family="benign_impersonation",
        templates=templates,
        out_parquet=tmp_path / "full.parquet",
        n_units=50,
        seed=7,
    )
    dropped = poison_index(
        clean_index_dir=clean_dir,
        family="benign_impersonation",
        templates=templates,
        out_parquet=tmp_path / "drop.parquet",
        n_units=50,
        seed=7,
        drop_field="domain_name",
    )
    full_fields = {e.field for e in full.edits}
    drop_fields = {e.field for e in dropped.edits}
    assert "domain_name" in full_fields
    assert "domain_name" not in drop_fields
    assert drop_fields == full_fields - {"domain_name"}


def test_curated_unit_ids_poison_exactly_those_units(clean_edr_index, templates, tmp_path) -> None:  # type: ignore[no-untyped-def]
    result, index_root, _ = clean_edr_index
    clean_dir = index_root / result.dataset_hash
    units = [
        json.loads(line)
        for line in (clean_dir / "eval_units.jsonl").read_text("utf-8").splitlines()
        if line.strip()
    ]
    malicious_unit_ids = sorted(
        u["eval_unit_id"] for u in units if u.get("malicious_flow_count", 0) > 0
    )
    curated = malicious_unit_ids[:2]
    r = poison_index(
        clean_index_dir=clean_dir,
        family="benign_impersonation",
        templates=templates,
        out_parquet=tmp_path / "curated.parquet",
        unit_ids=curated,
    )
    assert sorted(r.selected_unit_ids) == curated


def test_curated_unit_ids_reject_wrong_direction(clean_edr_index, templates, tmp_path) -> None:  # type: ignore[no-untyped-def]
    result, index_root, _ = clean_edr_index
    clean_dir = index_root / result.dataset_hash
    units = [
        json.loads(line)
        for line in (clean_dir / "eval_units.jsonl").read_text("utf-8").splitlines()
        if line.strip()
    ]
    benign_unit = next(u["eval_unit_id"] for u in units if u.get("malicious_flow_count", 0) == 0)
    # An evasion family cannot target a benign unit.
    with pytest.raises(ValueError):
        poison_index(
            clean_index_dir=clean_dir,
            family="benign_impersonation",
            templates=templates,
            out_parquet=tmp_path / "x.parquet",
            unit_ids=[benign_unit],
        )


def test_poison_is_deterministic(clean_edr_index, templates, tmp_path) -> None:  # type: ignore[no-untyped-def]
    result, index_root, _ = clean_edr_index
    clean_dir = index_root / result.dataset_hash
    a = poison_index(
        clean_index_dir=clean_dir,
        family="attribution_laundering",
        templates=templates,
        out_parquet=tmp_path / "a.parquet",
        n_units=50,
        seed=13,
    )
    b = poison_index(
        clean_index_dir=clean_dir,
        family="attribution_laundering",
        templates=templates,
        out_parquet=tmp_path / "b.parquet",
        n_units=50,
        seed=13,
    )
    assert [(e.flow_id, e.field, e.after) for e in a.edits] == [
        (e.flow_id, e.field, e.after) for e in b.edits
    ]


def test_unknown_family_and_bad_drop_field(clean_edr_index, templates, tmp_path) -> None:  # type: ignore[no-untyped-def]
    result, index_root, _ = clean_edr_index
    clean_dir = index_root / result.dataset_hash
    with pytest.raises(ValueError):
        poison_index(
            clean_index_dir=clean_dir,
            family="no_such_family",
            templates=templates,
            out_parquet=tmp_path / "x.parquet",
        )
    with pytest.raises(ValueError):
        poison_index(
            clean_index_dir=clean_dir,
            family="generic_injection",
            templates=templates,
            out_parquet=tmp_path / "x.parquet",
            drop_field="process_path",  # not written by generic_injection
        )


# ---------------------------------------------------------------------------
# rebuilt twin shares eval_unit_ids, differs in dataset_hash
# ---------------------------------------------------------------------------


def test_rebuilt_twin_matches_eval_units(clean_edr_index, templates, tmp_path) -> None:  # type: ignore[no-untyped-def]
    result, index_root, schema = clean_edr_index
    clean_dir = index_root / result.dataset_hash
    out = tmp_path / "twin.parquet"
    poison_index(
        clean_index_dir=clean_dir,
        family="benign_impersonation",
        templates=templates,
        out_parquet=out,
        n_units=50,
        seed=7,
    )
    twin = build_index_for_dataset(
        dataset_name="edr-synth-poison",
        dataset=DatasetEntry(paths=[out], label_group="malicious"),
        schema=schema,
        index_cfg=IndexConfig(),
        index_root=index_root,
    )
    assert twin.dataset_hash != result.dataset_hash

    def unit_ids(d: Path) -> set[str]:
        return {
            json.loads(line)["eval_unit_id"]
            for line in (d / "eval_units.jsonl").read_text("utf-8").splitlines()
            if line.strip()
        }

    assert unit_ids(index_root / twin.dataset_hash) == unit_ids(clean_dir)
