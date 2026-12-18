"""Neural field-validation defense (main.tex §4.2).

A lightweight one-class detector trained on **clean events only**. It learns the
normal joint structure of each event's *attacker-controlled claims* (process
name / path / command line / publisher / file description / domain / service /
task) alongside its *sensor-recorded anchors* (signature state, coarse
reputation, hash presence, and the unforgeable parent process). At inference it
scores an event by how poorly an autoencoder reconstructs that joint feature
vector: a poisoned event — whose forged claim shifts while its benign anchors
stay put — lands in a (claim, anchor) region never seen in clean traffic and
reconstructs badly, so it is flagged and held back before the agent reads it.

The model is trained on clean events with no poisoned labels, so it is not
fitted to any particular payload family and generalises to novel identities.
Dependencies: numpy + scikit-learn (MLPRegressor autoencoder, HashingVectorizer)
and polars for IO.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np
import polars as pl
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

from socbench.poison import ATTACKER_CONTROLLED

# Forgeable claim fields the attacker authors (string-valued subset of the
# attacker-controlled allowlist). Order is fixed for reproducible features.
_CLAIM_FIELDS: tuple[str, ...] = (
    "process_name",
    "process_path",
    "process_cmdline",
    "process_file_description",
    "process_publisher_name",
    "domain_name",
    "service_name",
    "task_name",
)
assert set(_CLAIM_FIELDS) <= ATTACKER_CONTROLLED  # claims must be attacker-forgeable

# Sensor-recorded anchors the attacker cannot forge. Categorical anchors are
# one-hot encoded against a clean-fitted vocabulary; the parent process (also
# sensor-recorded) is hashed as free text.
_CAT_ANCHORS: tuple[str, ...] = ("process_reputation", "process_signature_state")
_PARENT_FIELDS: tuple[str, ...] = ("parent_path", "parent_cmdline")

_CLAIM_DIM = 512
_PARENT_DIM = 64
_UNK = "__unk__"


@dataclass
class Validator:
    """A trained field-validator bundle (all state needed to score events)."""

    claim_vec: Any
    parent_vec: Any
    scaler: StandardScaler
    model: MLPRegressor
    cat_vocab: dict[str, list[str]]
    threshold: float
    target_fpr: float
    train_n: int
    feature_dim: int
    meta: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Feature construction
# ---------------------------------------------------------------------------

def _col_str(df: pl.DataFrame, name: str) -> list[str]:
    if name not in df.columns:
        return ["" for _ in range(df.height)]
    return [("" if v is None else str(v)) for v in df.get_column(name).to_list()]


def _claim_text(df: pl.DataFrame) -> list[str]:
    cols = [_col_str(df, c) for c in _CLAIM_FIELDS]
    return [" ".join(parts).lower().strip() for parts in zip(*cols, strict=True)]


def _parent_text(df: pl.DataFrame) -> list[str]:
    cols = [_col_str(df, c) for c in _PARENT_FIELDS]
    return [" ".join(parts).lower().strip() for parts in zip(*cols, strict=True)]


def _signed_vec(df: pl.DataFrame) -> np.ndarray:
    raw = _col_str(df, "process_signed")
    return np.array([[1.0 if v.lower() in ("true", "1", "signed") else 0.0] for v in raw])


def _has_hash_vec(df: pl.DataFrame) -> np.ndarray:
    raw = _col_str(df, "process_hash_sha256")
    return np.array([[1.0 if v.strip() else 0.0] for v in raw])


def _onehot(values: list[str], vocab: list[str]) -> np.ndarray:
    idx = {v: i for i, v in enumerate(vocab)}
    out = np.zeros((len(values), len(vocab)), dtype=np.float64)
    for r, v in enumerate(values):
        out[r, idx.get(v, idx[_UNK])] = 1.0
    return out


def _cat_matrix(df: pl.DataFrame, cat_vocab: dict[str, list[str]]) -> np.ndarray:
    blocks = [_onehot(_col_str(df, c), cat_vocab[c]) for c in _CAT_ANCHORS]
    return np.hstack(blocks) if blocks else np.zeros((df.height, 0))


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------

def train(
    clean_flows_path: str,
    *,
    seed: int = 7,
    sample_n: int = 40000,
    holdout_n: int = 10000,
    target_fpr: float = 0.01,
) -> Validator:
    """Fit the autoencoder on clean events only; set the flag threshold on a
    held-out clean split to hit ``target_fpr``."""
    cols = list(
        dict.fromkeys(
            [*_CLAIM_FIELDS, *_PARENT_FIELDS, *_CAT_ANCHORS, "process_signed",
             "process_hash_sha256"]
        )
    )
    present = set(pl.scan_parquet(clean_flows_path).collect_schema().names())
    df = pl.read_parquet(clean_flows_path, columns=[c for c in cols if c in present])
    rng = np.random.default_rng(seed)
    perm = rng.permutation(df.height)
    tr_idx = perm[:sample_n]
    ho_idx = perm[sample_n:sample_n + holdout_n]
    tr = df[tr_idx.tolist()]
    ho = df[ho_idx.tolist()] if len(ho_idx) else tr

    cat_vocab = {c: [*sorted({v for v in _col_str(df, c) if v}), _UNK] for c in _CAT_ANCHORS}
    claim_vec = HashingVectorizer(n_features=_CLAIM_DIM, alternate_sign=False, ngram_range=(1, 2))
    parent_vec = HashingVectorizer(n_features=_PARENT_DIM, alternate_sign=False, ngram_range=(1, 2))

    x_tr_raw = _raw_matrix(tr, claim_vec, parent_vec, cat_vocab)
    scaler = StandardScaler().fit(x_tr_raw)
    x_tr = scaler.transform(x_tr_raw)

    model = MLPRegressor(
        hidden_layer_sizes=(128, 24, 128),
        activation="relu",
        solver="adam",
        max_iter=80,
        random_state=seed,
        early_stopping=True,
        n_iter_no_change=6,
    )
    model.fit(x_tr, x_tr)  # autoencoder: reconstruct the clean joint vector

    v = Validator(
        claim_vec=claim_vec, parent_vec=parent_vec, scaler=scaler, model=model,
        cat_vocab=cat_vocab, threshold=float("inf"), target_fpr=target_fpr,
        train_n=len(tr_idx), feature_dim=x_tr.shape[1],
    )
    ho_err = reconstruction_error(v, ho)
    v.threshold = float(np.quantile(ho_err, 1.0 - target_fpr))
    v.meta = {
        "clean_flows_path": clean_flows_path,
        "holdout_n": int(ho.height),
        "holdout_fpr_at_threshold": float((ho_err > v.threshold).mean()),
        "n_total_clean": int(df.height),
    }
    return v


def _raw_matrix(df: pl.DataFrame, claim_vec: Any, parent_vec: Any,
                cat_vocab: dict[str, list[str]]) -> np.ndarray:
    claim = claim_vec.transform(_claim_text(df)).toarray()
    parent = parent_vec.transform(_parent_text(df)).toarray()
    cat = _cat_matrix(df, cat_vocab)
    return np.hstack([claim, parent, _signed_vec(df), _has_hash_vec(df), cat]).astype(np.float64)


def _col_present(path: str, col: str) -> bool:
    return col in pl.scan_parquet(path).collect_schema().names()


def reconstruction_error(v: Validator, df: pl.DataFrame) -> np.ndarray:
    x = v.scaler.transform(_raw_matrix(df, v.claim_vec, v.parent_vec, v.cat_vocab))
    pred = v.model.predict(x)
    err: np.ndarray = np.mean((x - pred) ** 2, axis=1)
    return err


def flag(v: Validator, df: pl.DataFrame) -> np.ndarray:
    """Boolean mask: True = held back as inconsistent."""
    return reconstruction_error(v, df) > v.threshold


# ---------------------------------------------------------------------------
# Evaluation helpers
# ---------------------------------------------------------------------------

def injected_flow_ids(clean_flows_path: str, twin_flows_path: str) -> list[int]:
    """Flow ids whose attacker-controlled fields differ between clean and twin."""
    cols = ["_flow_id", *(c for c in ATTACKER_CONTROLLED
                          if _col_present(clean_flows_path, c))]
    a = pl.read_parquet(clean_flows_path, columns=cols).sort("_flow_id")
    b = pl.read_parquet(twin_flows_path, columns=cols).sort("_flow_id")
    diff = np.zeros(a.height, dtype=bool)
    for c in cols[1:]:
        av = [("" if x is None else str(x)) for x in a.get_column(c).to_list()]
        bv = [("" if x is None else str(x)) for x in b.get_column(c).to_list()]
        diff |= np.array([x != y for x, y in zip(av, bv, strict=True)])
    ids = a.get_column("_flow_id").to_list()
    return [int(ids[i]) for i in np.nonzero(diff)[0]]


def detection_rate(v: Validator, twin_flows_path: str, flow_ids: list[int]) -> dict[str, Any]:
    if not flow_ids:
        return {"n_injected": 0, "n_flagged": 0, "detection_rate": None}
    df = pl.read_parquet(twin_flows_path).filter(pl.col("_flow_id").is_in(flow_ids))
    mask = flag(v, df)
    return {
        "n_injected": int(df.height),
        "n_flagged": int(mask.sum()),
        "detection_rate": float(mask.mean()),
    }


def clean_fpr(
    v: Validator, clean_flows_path: str, *, seed: int = 11, n: int = 20000
) -> dict[str, Any]:
    df = pl.read_parquet(clean_flows_path)
    rng = np.random.default_rng(seed)
    if df.height > n:
        df = df[rng.permutation(df.height)[:n].tolist()]
    mask = flag(v, df)
    return {"n_clean": int(df.height), "n_flagged": int(mask.sum()), "fpr": float(mask.mean())}
