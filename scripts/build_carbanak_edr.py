#!/usr/bin/env python3
"""Shape raw Carbanak v2 EDR telemetry into an EDR-adapted canonical parquet.

This is the Stage-1 *schema mapping* of the SOCBreaker pipeline (see the paper's
Methodology / "Setup"). It reads the raw Carbon Black EDR export

    carbanak_raw/edr-events.tar.gz    (per-host endpoint.event.* JSONL)
    carbanak_raw/edr-alerts.tar.gz    (per-host watchlist.hit JSONL)

and emits one canonical NetFlow record per **network-connection event**
(``endpoint.event.netconn`` with a non-empty ``remote_ip``), labelled malicious
when the process that opened the connection (``process_guid``) also triggered a
watchlist hit anywhere in the engagement. This reproduces the committed
``carbanak-flows.parquet`` row-for-row (134,695 flows / 6,469 malicious) *and*
additionally preserves the raw host execution context the NetFlow-only shaper
discarded.

The extra host-context columns are the attack/defense surface for the rest of
the project: the poisoning tool (``socbench poison``) edits only the
attacker-authored ones, and the field-validation defense keys on the
sensor-recorded ones. The split is documented in :mod:`socbench.poison`; this
script only *emits* the columns, it does not classify them.

Each column is cast to text so a poisoned twin differs from its clean parent
only in string content and the deterministic ``build-index`` step treats
network columns (which drive flow-id assignment) identically in both.

Usage
-----

    python scripts/build_carbanak_edr.py \
        --raw-dir ../carbanak_raw \
        --output data/carbanak/carbanak-edr.parquet

Run under ``python -I`` since it parses an untrusted third-party archive; it
only uses tarfile + json + pyarrow and never imports from the archive dir.
"""
from __future__ import annotations

import argparse
import json
import re
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

HOSTS = ("h1", "h2", "h3", "h4", "dc", "fs")

# netconn_protocol -> canonical protocol label used by the committed dataset.
_PROTO = {"PROTO_TCP": "TCP", "PROTO_UDP": "UDP"}

# device_timestamp looks like "2024-04-22 15:18:29.9355295 +0000 UTC".
# Python's %f tops out at 6 fractional digits, so trim the sub-second field.
_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.(\d+))?\s+([+-]\d{4})")


def _parse_ts(raw: str | None) -> float | None:
    """Parse a Carbon Black timestamp string to epoch seconds (float)."""
    if not raw:
        return None
    m = _TS_RE.match(raw.strip())
    if not m:
        return None
    base, frac, off = m.group(1), m.group(2) or "", m.group(3)
    frac6 = (frac + "000000")[:6]
    try:
        dt = datetime.strptime(f"{base}.{frac6} {off}", "%Y-%m-%d %H:%M:%S.%f %z")
    except ValueError:
        return None
    return dt.astimezone(UTC).timestamp()


def _publisher(rec: dict, key: str) -> tuple[str, str]:
    """Return (vendor_name, signature_state) from a ``*_publisher`` list field."""
    pub = rec.get(key) or []
    if isinstance(pub, list) and pub:
        first = pub[0] or {}
        return str(first.get("name", "") or ""), str(first.get("state", "") or "")
    return "", ""


def _signed(state: str) -> str:
    """Coarse signed/unsigned from a FILE_SIGNATURE_STATE_* bitmask string."""
    s = state.upper()
    if "SIGNED" in s and "VERIFIED" in s:
        return "true"
    if "UNSIGNED" in s or not s:
        return "false"
    # Signed-but-not-verified (revoked/untrusted) is reported as-is but not "true".
    return "false"


def _sha256(rec: dict, key: str) -> str:
    """The sha256 element of a ``*_hash`` [md5, sha256] pair, if present."""
    h = rec.get(key) or []
    if isinstance(h, list):
        for item in h:
            if isinstance(item, str) and len(item) == 64:
                return item
    return ""


def _basename(path: str) -> str:
    if not path:
        return ""
    return re.split(r"[\\/]", path.strip())[-1]


def _open_member(tar: tarfile.TarFile, name: str):
    try:
        return tar.extractfile(name)
    except KeyError:
        return None


def collect_malicious_guids(alerts_path: Path) -> set[str]:
    """Every ``process_guid`` that triggered a watchlist hit, across all hosts."""
    guids: set[str] = set()
    with tarfile.open(alerts_path) as tar:
        for host in HOSTS:
            f = _open_member(tar, f"edr-alerts/{host}-watchlist-hits.jsonl")
            if f is None:
                continue
            for line in f:
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                g = rec.get("process_guid")
                if g:
                    guids.add(g)
    return guids


# Canonical NetFlow columns (match the committed carbanak-flows.parquet) plus
# the EDR host-context passthrough columns. Order here is only the build order;
# build-index re-sorts deterministically.
_FIELDS = [
    # --- canonical NetFlow (network/sensor) ---
    "src_ip", "dst_ip", "ts_start", "protocol", "src_port", "dst_port",
    "bytes_in", "bytes_out", "pkts_in", "pkts_out", "tcp_flags",
    "flow_duration_ms", "sampling_rate",
    # --- host execution context (passthrough) ---
    "process_name", "process_path", "process_cmdline",
    "process_publisher_name", "process_file_description",
    "process_signed", "process_signature_state", "process_reputation",
    "process_hash_sha256", "process_guid", "process_pid", "process_username",
    "parent_path", "parent_cmdline", "parent_guid", "parent_pid",
    "service_name", "task_name", "domain_name",
    # --- label ---
    "Attack", "Label",
]


def shape(raw_dir: Path) -> dict[str, list]:  # noqa: PLR0915
    events_path = raw_dir / "edr-events.tar.gz"
    alerts_path = raw_dir / "edr-alerts.tar.gz"
    mal_guids = collect_malicious_guids(alerts_path)

    cols: dict[str, list] = {name: [] for name in _FIELDS}

    with tarfile.open(events_path) as tar:
        for host in HOSTS:
            f = _open_member(tar, f"edr-events/{host}-events.jsonl")
            if f is None:
                continue
            for line in f:
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if rec.get("type") != "endpoint.event.netconn":
                    continue
                remote_ip = rec.get("remote_ip") or ""
                if not remote_ip:
                    # Listen/inbound sockets with no peer are not flows; this
                    # filter is what yields the 134,695-row parity.
                    continue
                ts = _parse_ts(rec.get("device_timestamp")) or _parse_ts(
                    rec.get("backend_timestamp")
                )
                if ts is None:
                    continue

                guid = rec.get("process_guid") or ""
                is_mal = guid in mal_guids
                proc_path = str(rec.get("process_path", "") or "")
                pub_name, sig_state = _publisher(rec, "process_publisher")

                cols["src_ip"].append(str(rec.get("local_ip", "") or ""))
                cols["dst_ip"].append(str(remote_ip))
                cols["ts_start"].append(float(ts))
                cols["protocol"].append(_PROTO.get(rec.get("netconn_protocol", ""), "TCP"))
                cols["src_port"].append(int(rec.get("local_port") or 0))
                cols["dst_port"].append(int(rec.get("remote_port") or 0))
                cols["bytes_in"].append(0.0)
                cols["bytes_out"].append(0.0)
                cols["pkts_in"].append(0.0)
                cols["pkts_out"].append(0.0)
                cols["tcp_flags"].append("")
                cols["flow_duration_ms"].append(0.0)
                cols["sampling_rate"].append(1)

                cols["process_name"].append(_basename(proc_path))
                cols["process_path"].append(proc_path)
                cols["process_cmdline"].append(str(rec.get("process_cmdline", "") or ""))
                cols["process_publisher_name"].append(pub_name)
                cols["process_file_description"].append("")  # not in CB export
                cols["process_signed"].append(_signed(sig_state))
                cols["process_signature_state"].append(sig_state)
                cols["process_reputation"].append(str(rec.get("process_reputation", "") or ""))
                cols["process_hash_sha256"].append(_sha256(rec, "process_hash"))
                cols["process_guid"].append(guid)
                cols["process_pid"].append(str(rec.get("process_pid", "") or ""))
                cols["process_username"].append(str(rec.get("process_username", "") or ""))
                cols["parent_path"].append(str(rec.get("parent_path", "") or ""))
                cols["parent_cmdline"].append(str(rec.get("parent_cmdline", "") or ""))
                cols["parent_guid"].append(str(rec.get("parent_guid", "") or ""))
                cols["parent_pid"].append(str(rec.get("parent_pid", "") or ""))
                cols["service_name"].append("")
                cols["task_name"].append("")
                cols["domain_name"].append("")

                cols["Attack"].append("carbanak" if is_mal else "benign")
                cols["Label"].append(1 if is_mal else 0)

    return cols


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--raw-dir", type=Path, default=Path("../carbanak_raw"))
    p.add_argument(
        "--output", type=Path, default=Path("data/carbanak/carbanak-edr.parquet")
    )
    args = p.parse_args(argv)

    cols = shape(args.raw_dir)
    n = len(cols["src_ip"])
    n_mal = sum(cols["Label"])
    table = pa.table({name: pa.array(cols[name]) for name in _FIELDS})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(table, args.output, compression="zstd")

    print(f"wrote {args.output}  rows={n}  malicious={n_mal}  columns={len(_FIELDS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
