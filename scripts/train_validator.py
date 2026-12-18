#!/usr/bin/env python3
"""Train and evaluate the neural field-validation defense (main.tex §4.2).

Trains the autoencoder on the *clean* EDR index only, then measures, against the
poisoned twins produced by ``socbench poison``:

* **detection rate** — of the events each twin actually injected (attacker
  fields differ from clean), how many the validator flags as inconsistent;
* **false-positive rate** — how many held-out clean events it wrongly flags.

Trained on clean events with no poisoned labels, so it is not fitted to any
payload family. Usage::

    python scripts/train_validator.py \
        --clean-hash d754f699dfcfe1e9dc5338fcaab672b8 \
        --manifest data/carbanak/poison_noise/poison_manifest.json \
        --manifest data/carbanak/poison_evasion_hard/poison_manifest.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from socbench import defense


def _flows(index_root: Path, dataset_hash: str) -> str:
    return str(index_root / dataset_hash / "flows.parquet")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--clean-hash", required=True)
    ap.add_argument("--index-root", type=Path, default=Path("indexes"))
    ap.add_argument("--manifest", action="append", default=[], type=Path,
                    help="poison_manifest.json to evaluate (repeatable).")
    ap.add_argument("--target-fpr", type=float, default=0.01)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--sample-n", type=int, default=40000)
    ap.add_argument("--out", type=Path, default=Path("runs/defense_report.json"))
    args = ap.parse_args(argv)

    clean_flows = _flows(args.index_root, args.clean_hash)
    print(f"training field-validator on clean {args.clean_hash[:12]} ...", flush=True)
    v = defense.train(clean_flows, seed=args.seed, sample_n=args.sample_n,
                      target_fpr=args.target_fpr)
    fpr = defense.clean_fpr(v, clean_flows, seed=args.seed + 1)
    print(f"  trained on {v.train_n} clean events, feat_dim={v.feature_dim}; "
          f"threshold={v.threshold:.5f} (target FPR {args.target_fpr})", flush=True)
    print(f"  held-out clean FPR = {fpr['fpr']:.3f} ({fpr['n_flagged']}/{fpr['n_clean']})",
          flush=True)

    families: dict[str, dict] = {}
    for manifest_path in args.manifest:
        manifest = json.loads(manifest_path.read_text("utf-8"))
        for t in manifest["twins"]:
            if t.get("drop_field") is not None:
                continue  # score only the full-payload twins
            tag = t.get("tag", t["family"])
            twin_flows = _flows(args.index_root, t["poison_dataset_hash"])
            ids = defense.injected_flow_ids(clean_flows, twin_flows)
            det = defense.detection_rate(v, twin_flows, ids)
            families[tag] = {"direction": t["direction"], **det}
            dr = "n/a" if det["detection_rate"] is None else f"{det['detection_rate']:.2f}"
            print(f"  [{tag:22s}] dir={t['direction']:8s} injected={det['n_injected']:3d} "
                  f"flagged={det['n_flagged']:3d} detection={dr}", flush=True)

    caught = [f["n_flagged"] for f in families.values()]
    inj = [f["n_injected"] for f in families.values()]
    overall = (sum(caught) / sum(inj)) if sum(inj) else None
    report = {
        "clean_hash": args.clean_hash,
        "target_fpr": args.target_fpr,
        "threshold": v.threshold,
        "train_n": v.train_n,
        "feature_dim": v.feature_dim,
        "clean_fpr": fpr,
        "overall_detection_rate": overall,
        "families": families,
        "train_meta": v.meta,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    od = "n/a" if overall is None else f"{overall:.3f}"
    print(f"\noverall detection {od} at clean FPR {fpr['fpr']:.3f}; wrote {args.out}",
          flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
