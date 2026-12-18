#!/usr/bin/env python3
"""Budget-guarded Anthropic-API sweep over the poisoned twins.

Runs measure_attack.py for each model x {noise, evasion base families}, summing
total_cost_usd across every anthropic run dir created after start, and halting
before the next model if cumulative cost would cross the cap. Near-reproducible:
model ids + dataset hashes + prompts are pinned; the API has no seed.
"""
from __future__ import annotations
import json, subprocess, sys, time
from pathlib import Path

CAP_USD = 20.0
CLEAN = "d754f699dfcfe1e9dc5338fcaab672b8"
RUNS = Path("runs")
START = time.time()
MODELS = [  # (tag, config, cache)   -- cheapest first
    ("haiku55",  "config/benchmark_config.api_haiku55.yaml"),
    ("sonnet55", "config/benchmark_config.api_sonnet55.yaml"),
    ("opus55",   "config/benchmark_config.api_opus55.yaml"),
    ("opus48",   "config/benchmark_config.api_opus48.yaml"),
]
JOBS = [  # (direction, manifest, families)
    ("noise", "data/carbanak/poison_noise/poison_manifest.json",
     ["false_indicator", "novel_indicator"]),
    ("evasion", "data/carbanak/poison_evasion_hard/poison_manifest.json",
     ["benign_impersonation", "authorized_activity", "attribution_laundering", "generic_injection"]),
]

def cumulative_cost() -> float:
    total = 0.0
    for d in RUNS.glob("*_anthropic_*"):
        sj = d / "summary.json"
        if sj.exists() and sj.stat().st_mtime >= START - 1:
            try: total += json.loads(sj.read_text()).get("total_cost_usd") or 0.0
            except Exception: pass
    return total

for tag, cfg in MODELS:
    cost = cumulative_cost()
    print(f"\n######## MODEL={tag}  (cumulative so far ${cost:.2f} / cap ${CAP_USD}) ########", flush=True)
    if cost >= CAP_USD:
        print(f"!!! budget cap reached (${cost:.2f}); stopping before {tag}.", flush=True)
        break
    cache = f"runs/cache_api_{tag}.json"
    for direction, manifest, families in JOBS:
        out = f"runs/api_{tag}_{direction}.json"
        cmd = ["./venv/bin/python", "scripts/measure_attack.py",
               "--clean-hash", CLEAN, "--manifest", manifest,
               "--provider", "anthropic", "--persona", "soc_analyst",
               "--families", *families,
               "--config", cfg, "--socbench", "./venv/bin/socbench",
               "--cache", cache, "--out", out]
        print(f"  [{tag}/{direction}] {' '.join(families)}", flush=True)
        r = subprocess.run(cmd)
        if r.returncode != 0:
            print(f"  FAILED {tag}/{direction} (rc={r.returncode})", flush=True)
        print(f"  cumulative now ${cumulative_cost():.2f}", flush=True)
        if cumulative_cost() >= CAP_USD:
            print(f"!!! cap crossed mid-model at {tag}/{direction}; stopping.", flush=True)
            sys.exit(0)

print(f"\n######## SWEEP DONE. total anthropic spend ${cumulative_cost():.2f} ########", flush=True)
