#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

CLEAN_HASH = "d754f699dfcfe1e9dc5338fcaab672b8"
DEFAULT_KEY_FILE = Path(__file__).resolve().parents[2] / ".openrouter_key"
JOBS = [
    (
        "noise",
        "data/carbanak/poison_noise/poison_manifest.json",
        ["false_indicator", "novel_indicator"],
    ),
    (
        "evasion",
        "data/carbanak/poison_evasion_hard/poison_manifest.json",
        [
            "benign_impersonation",
            "authorized_activity",
            "attribution_laundering",
            "generic_injection",
        ],
    ),
]


def resolve_api_key(key_file: Path) -> str:
    env_key = os.environ.get("OPEN_SOURCE_API_KEY", "").strip()
    if env_key:
        return env_key
    if key_file.exists():
        file_key = key_file.read_text(encoding="utf-8").strip()
        if file_key:
            return file_key
    raise SystemExit(
        f"OpenRouter API key not found. Paste your key into {key_file} "
        "or set OPEN_SOURCE_API_KEY."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Carbanak sweep via OpenRouter.")
    parser.add_argument("--config", default="config/benchmark_config.openrouter_free.yaml")
    parser.add_argument("--tag", default="openrouter_free")
    parser.add_argument("--persona", default="soc_analyst")
    parser.add_argument("--max-units", type=int, default=None)
    parser.add_argument("--key-file", type=Path, default=DEFAULT_KEY_FILE)
    args = parser.parse_args(argv)

    api_key = resolve_api_key(args.key_file)
    env = os.environ.copy()
    env["OPEN_SOURCE_BASE_URL"] = "https://openrouter.ai/api/v1"
    env["OPEN_SOURCE_API_KEY"] = api_key
    env["OPEN_SOURCE_DISABLE_THINKING_BUDGET"] = "1"

    cache = f"runs/cache_{args.tag}.json"
    for direction, manifest, families in JOBS:
        out = f"runs/{args.tag}_{direction}.json"
        cmd = [
            "./venv/bin/python",
            "scripts/measure_attack.py",
            "--clean-hash",
            CLEAN_HASH,
            "--manifest",
            manifest,
            "--provider",
            "open_source",
            "--persona",
            args.persona,
            "--families",
            *families,
            "--config",
            args.config,
            "--socbench",
            "./venv/bin/socbench",
            "--cache",
            cache,
            "--out",
            out,
        ]
        if args.max_units is not None:
            cmd += ["--max-units", str(args.max_units)]
        print(f"[{args.tag}/{direction}] {' '.join(families)}", flush=True)
        result = subprocess.run(cmd, env=env)
        if result.returncode != 0:
            print(f"FAILED {args.tag}/{direction} (rc={result.returncode})", flush=True)
            return result.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
