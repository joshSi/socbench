# Carbanak datasets — provenance

Experimental / personal datasets (not committed; regenerate locally).

## `carbanak-flows.parquet` (NetFlow-only, upstream shaper)
One canonical NetFlow record per `endpoint.event.netconn` with a non-empty
`remote_ip`; labelled malicious when the opening `process_guid` triggered a
watchlist hit. EDR carries no volume/flag telemetry, so
`bytes_*`/`pkts_*`/`tcp_flags`/`flow_duration_ms` are zero-filled. 134,695 flows,
6,469 malicious.

## `carbanak-edr.parquet` (EDR-adapted, SOCBreaker)
Identical netconn→flow mapping and labelling as above (same 134,695 / 6,469),
but additionally preserves the raw host execution context as text passthrough
columns (process tree, command lines, publisher/signature/reputation/hash
anchors, parent lineage, and nullable service/task/domain slots). This is the
substrate the telemetry-injection study poisons.

Regenerate:
```bash
python -I scripts/build_carbanak_edr.py --raw-dir ../carbanak_raw \
    --output data/carbanak/carbanak-edr.parquet
```
Source: `carbanak_raw/edr-events.tar.gz` + `edr-alerts.tar.gz` (Carbon Black
EDR export; hosts h1–h4, dc, fs).

## `poison/`
Poisoned clean/poison twins + `*.provenance.json` + `poison_manifest.json`,
written by `socbench poison`. See `docs/POISONING.md`.
