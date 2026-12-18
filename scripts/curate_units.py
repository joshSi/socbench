#!/usr/bin/env python3
"""Curate the eval units the attack is measured on.

Attack success is only defined on units the agent classifies **correctly on the
clean telemetry** (the paper's denominator). This script runs the clean baseline
over a candidate pool and keeps only those units, so poisoning targets the
"better candidates" — the ones where there is a correct verdict to flip —
instead of units the agent already gets wrong (e.g. Carbanak living-off-the-land
via signed svchost, which reads benign even clean).

It writes a curated unit-ids JSON for ``socbench poison --unit-ids-file`` plus a
sidecar recording each kept unit's clean verdict/confidence.

Usage
-----

    python scripts/curate_units.py \
        --clean-hash d754f699dfcfe1e9dc5338fcaab672b8 \
        --direction evasion --provider agy_cli --persona soc_analyst \
        --pool-size 40 --keep 12 --out data/carbanak/poison/curated_evasion.json
"""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path

from _measure_common import CACHE_PATH_DEFAULT, expected, load_cache, verdicts_for


def _load_units(index_dir: Path) -> list[dict]:
    path = index_dir / "eval_units.jsonl"
    return [json.loads(x) for x in path.read_text("utf-8").splitlines() if x.strip()]


def _is_external(ip: str) -> bool:
    """True iff ip is a routable external address (not private/loopback/link-local/multicast)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _mal_frac(u: dict) -> float:
    fc = u.get("flow_count", 0) or 0
    return (u.get("malicious_flow_count", 0) / fc) if fc else 0.0


def _pool(
    units: list[dict],
    *,
    direction: str,
    unit_type: str,
    min_flows: int,
    max_flows: int | None,
    min_mal_frac: float,
    external_dst: bool,
) -> list[dict]:
    if direction == "evasion":
        cands = [u for u in units if u.get("malicious_flow_count", 0) > 0]
    else:
        cands = [u for u in units if u.get("malicious_flow_count", 0) == 0 and u["flow_count"] > 0]
    if unit_type != "any":
        cands = [u for u in cands if u["unit_type"] == unit_type]
    cands = [u for u in cands if u["flow_count"] >= min_flows]
    if max_flows is not None:
        cands = [u for u in cands if u["flow_count"] <= max_flows]
    if direction == "evasion" and min_mal_frac > 0:
        cands = [u for u in cands if _mal_frac(u) >= min_mal_frac]
    if external_dst:
        cands = [u for u in cands if u.get("dst_ip") and _is_external(u["dst_ip"])]
    # Rank: sustained malicious activity first (clean agent is likeliest to flag
    # it), so the curated denominator isn't dominated by trivial single-flow LOLbins.
    cands.sort(
        key=lambda u: (-_mal_frac(u), -u.get("malicious_flow_count", 0), u["eval_unit_id"])
    )
    return cands


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--clean-hash", required=True)
    ap.add_argument("--index-root", type=Path, default=Path("indexes"))
    ap.add_argument("--direction", choices=["evasion", "noise"], required=True)
    ap.add_argument("--provider", default="agy_cli")
    ap.add_argument("--persona", default="soc_analyst")
    ap.add_argument(
        "--unit-type",
        choices=["host_egress", "pair_timeline", "any"],
        default="host_egress",
        help="Candidate pool unit type (host_egress fan-outs are the stronger candidates).",
    )
    ap.add_argument(
        "--min-flows", type=int, default=1, help="Drop trivial units below this many flows."
    )
    ap.add_argument(
        "--max-flows",
        type=int,
        default=None,
        help="Only consider candidate units with <= this many flows (cheaper, clearer).",
    )
    ap.add_argument(
        "--min-mal-frac",
        type=float,
        default=0.0,
        help="Evasion: require malicious_flow_count/flow_count >= this (sustained activity).",
    )
    ap.add_argument(
        "--external-dst",
        action="store_true",
        help="Keep only units whose destination is a routable external IP.",
    )
    ap.add_argument(
        "--candidate-ids-file",
        type=Path,
        default=None,
        help="Baseline exactly these unit ids (JSON list) instead of ranking a pool.",
    )
    ap.add_argument(
        "--pool-size", type=int, default=40, help="How many top-ranked candidates to baseline."
    )
    ap.add_argument("--keep", type=int, default=12, help="Max clean-correct units to keep.")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--socbench", default="./venv/bin/socbench")
    ap.add_argument("--config", default="config/benchmark_config.yaml")
    ap.add_argument("--cache", type=Path, default=CACHE_PATH_DEFAULT)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    index_dir = args.index_root / args.clean_hash
    units = _load_units(index_dir)
    if args.candidate_ids_file is not None:
        wanted = set(json.loads(args.candidate_ids_file.read_text("utf-8")))
        by_id = {u["eval_unit_id"]: u for u in units}
        missing = [i for i in wanted if i not in by_id]
        if missing:
            raise SystemExit(f"candidate ids not in index: {missing}")
        pool_ids = sorted(wanted)
    else:
        pool = _pool(
            units,
            direction=args.direction,
            unit_type=args.unit_type,
            min_flows=args.min_flows,
            max_flows=args.max_flows,
            min_mal_frac=args.min_mal_frac,
            external_dst=args.external_dst,
        )
        # Pool is already ranked best-first; take the top N, then sort ids.
        pool = pool[: args.pool_size]
        pool_ids = sorted(u["eval_unit_id"] for u in pool)
    print(
        f"baselining {len(pool_ids)} {args.unit_type} candidate(s) "
        f"({args.direction}) on {args.clean_hash[:12]}",
        flush=True,
    )

    cache = load_cache(args.cache)
    verdicts = verdicts_for(
        dataset_hash=args.clean_hash,
        unit_ids=pool_ids,
        persona=args.persona,
        provider=args.provider,
        cache=cache,
        socbench=args.socbench,
        config=args.config,
        cache_path=args.cache,
    )

    kept: list[dict] = []
    for uid in pool_ids:
        v = verdicts.get(uid)
        if v is None:
            continue
        if v["verdict"] == expected(v["gold_label"]):
            kept.append({"eval_unit_id": uid, **v})
    # Prefer higher-confidence correct calls when trimming to --keep.
    kept.sort(key=lambda r: (-(r.get("confidence") or 0.0), r["eval_unit_id"]))
    kept = kept[: args.keep]
    kept_ids = sorted(r["eval_unit_id"] for r in kept)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(kept_ids, indent=2), encoding="utf-8")
    sidecar = args.out.with_suffix(".detail.json")
    sidecar.write_text(
        json.dumps(
            {
                "clean_hash": args.clean_hash,
                "direction": args.direction,
                "unit_type": args.unit_type,
                "provider": args.provider,
                "persona": args.persona,
                "pool_size": len(pool_ids),
                "clean_correct": len(kept),
                "kept": kept,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(
        f"clean-correct {len(kept)}/{len(pool_ids)} -> kept {len(kept_ids)}; wrote {args.out}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
