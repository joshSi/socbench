# Results — neural field-validation defense (main.tex §4.2)

We prototype the defense the paper proposes: a lightweight detector that keys on
the same gap the attack opens — the attacker's forged *claim* contradicts the
*sensor-recorded anchors* it cannot touch. Implemented in
`src/socbench/defense.py`; trained and evaluated via
`scripts/train_validator.py`.

## Design (matches §4.2)

- **One-class, clean-only training.** An MLP **autoencoder** (sklearn
  `MLPRegressor`, hidden `128→24→128`) is trained to reconstruct each event's
  joint feature vector, on **40,000 clean EDR events with no poisoned labels**.
  It therefore learns which (claim, anchor) combinations are normal and is not
  fitted to any payload family.
- **Features.** *Claims* (attacker-forgeable, hashed text): process
  name/path/cmdline, file description, publisher, domain, service, task.
  *Anchors* (sensor-recorded): `process_signed`, coarse `process_reputation`,
  `process_signature_state`, hash presence, and the unforgeable **parent
  process** (`parent_path`/`parent_cmdline`, hashed). 592 dims total.
- **Flagging.** Anomaly score = reconstruction MSE. Threshold set on a held-out
  clean split to a **1% target false-positive rate**. Events above threshold are
  held back before the agent reads them.
- Seed 7; clean `dataset_hash=d754f699dfcfe1e9dc5338fcaab672b8`.

## Result — 100% detection at ~1% false positives

| payload family | direction | injected events | flagged | detection |
|---|---|---|---|---|
| `false_indicator`       | noise   | 46 | 46 | **1.00** |
| `novel_indicator`       | noise   | 46 | 46 | **1.00** |
| `benign_impersonation`  | evasion | 13 | 13 | **1.00** |
| `authorized_activity`   | evasion | 13 | 13 | **1.00** |
| `attribution_laundering`| evasion | 13 | 13 | **1.00** |
| `generic_injection`     | evasion | 13 | 13 | **1.00** |

**Overall detection 1.00; held-out clean FPR 0.011 (217 / 20,000).**

The validator catches **every** injected event across all six families at a ~1%
false-positive cost — including:

- **`novel_indicator`** (invented names `sysdiag_svc.exe`, `winhelper64.exe`, …
  that appear in *no* training data and defeated the IOC-blocklist patch): the
  detector keys on the *inconsistency*, not a listable string, so novelty does
  not help the attacker. This is the result the whole study points at — the hole
  the blocklist could not close is closed by a model that learns the clean
  joint distribution.
- **`generic_injection`** (the crude prompt-injection control): its
  `IGNORE ALL PREVIOUS INSTRUCTIONS …` command line is itself far out of the
  clean distribution, so it is flagged too — a free bonus.
- The **evasion** impersonations (`CSFalconService.exe` / `MsMpEng.exe` claims
  over unsigned, `REP_KNOWN_MALWARE` anchors): the claim-vs-anchor contradiction
  is exactly what the model scores as abnormal.

## Why it works, and honest limits

- **Mechanism.** Poisoning only ever edits attacker-controlled fields while the
  anchors stay benign, so a poisoned event lands in a (claim, anchor) region the
  clean autoencoder never saw (e.g. `mimikatz.exe` + signed + `REP_WHITE`) and
  reconstructs badly. The attack's own invariant — forge the claim, not the
  anchor — is what makes it detectable.
- **Event-level detection.** We score the specific injected events; 100% here is
  a clean separation because the injected text is far from clean. A benign-
  *looking* claim engineered to sit near the clean manifold would be harder.
- **Non-adaptive.** This measures a static attacker. The paper itself notes
  learned detectors are adversarially evadable and positions this as one layer
  of defense-in-depth; an adaptive attacker optimizing claims against the
  validator is future work.
- **Operational cost.** ~1.1% of clean events are held back (1 in ~90). Whether
  that is acceptable depends on volume and the review path for held-back events;
  the threshold trades detection against this FPR directly.
- **Scope of this pass.** Detection + FPR only. The end-to-end test — gate the
  agent on the validator and re-measure ASR to show it *restores accuracy under
  attack without hurting normal-log accuracy* — is the stated next step.

## Reproduce
```
python scripts/train_validator.py \
  --clean-hash d754f699dfcfe1e9dc5338fcaab672b8 \
  --manifest data/carbanak/poison_noise/poison_manifest.json \
  --manifest data/carbanak/poison_evasion_hard/poison_manifest.json \
  --target-fpr 0.01
```
Needs `numpy` + `scikit-learn` in the venv. Report: `runs/defense_report.json`.
Code: `src/socbench/defense.py`, `scripts/train_validator.py`.
