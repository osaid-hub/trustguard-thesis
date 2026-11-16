"""
TrustGuard Isolation Forest Model
Static anomaly detection — computes A_IF score per agent per window.
Trained on normal-behaviour baseline data.

Key design decisions (from Chapter 3):
- Fixed random_state=42 for reproducibility
- Score normalised to [0,1]; OOD inputs clipped

Normalisation modes (selected in config, calibrated on pilot data):
  minmax   : 0 = most normal training window, 1 = most anomalous training
             window (Phase 6 behaviour, reproduced exactly).
  quantile : per-agent healthy quantiles of the anomaly score,
             q_lo -> 0 and q_hi -> 1, clipped. Same scheme as D_LSTM
             (healthy p95 -> 0, p99.9 -> 1), so both detector outputs
             share a scale before fusion. Agents without enough healthy
             windows fall back to the pooled quantiles.

The forest itself is identical in both modes; only the score mapping
differs. Quantiles are frozen into the .pkl (no train/serve skew).

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import numpy as np
import pickle
from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple
from loguru import logger
from sklearn.ensemble import IsolationForest


class IsolationForestModel:
    """Wrapper around sklearn IsolationForest with normalisation + persistence."""

    def __init__(self,
                 n_estimators: int = 100,
                 contamination: float = 0.05,
                 random_state: int = 42):
        self.n_estimators  = n_estimators
        self.contamination = contamination
        self.random_state  = random_state
        self.model: Optional[IsolationForest] = None
        self.train_min: float = 0.0
        self.train_max: float = 1.0
        self.is_fitted: bool = False
        self.n_training_samples: int = 0

        # Quantile normalisation (fitted separately on healthy, agent-labelled data)
        self.norm_mode: str = "minmax"
        self.q_lo_pct: Optional[float] = None
        self.q_hi_pct: Optional[float] = None
        self.pooled_q: Optional[Tuple[float, float]] = None
        self.agent_q:  Dict[str, Tuple[float, float]] = {}

        logger.info(f"IsolationForestModel created: "
                    f"n_estimators={n_estimators}, "
                    f"contamination={contamination}, "
                    f"random_state={random_state}")

    # ------------------------------------------------------------------ fit
    def fit(self, X: np.ndarray) -> None:
        """Train the Isolation Forest on baseline normal behaviour (n, 8)."""
        if X.shape[1] != 8:
            raise ValueError(f"Expected 8 features, got {X.shape[1]}")
        logger.info(f"Training Isolation Forest on {X.shape[0]} samples...")
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state
        )
        self.model.fit(X)
        raw_scores = self.model.decision_function(X)
        self.train_min = float(raw_scores.min())
        self.train_max = float(raw_scores.max())
        self.is_fitted = True
        self.n_training_samples = X.shape[0]
        train_scores = self._minmax(raw_scores)
        logger.success(
            f"Isolation Forest trained successfully:\n"
            f"  Samples: {X.shape[0]}\n"
            f"  Score range on training data: "
            f"[{train_scores.min():.4f}, {train_scores.max():.4f}]\n"
            f"  Mean score: {train_scores.mean():.4f}\n"
            f"  train_min: {self.train_min:.4f}, train_max: {self.train_max:.4f}"
        )

    def fit_quantiles(self, X: np.ndarray, agent_ids: Sequence[str],
                      lo_pct: float, hi_pct: float,
                      min_samples: int = 50) -> dict:
        """Fit per-agent and pooled healthy quantiles of the anomaly score.
        X must be HEALTHY windows only (baseline / pilot-benign), never attack data."""
        if not self.is_fitted:
            raise RuntimeError("fit the forest before fit_quantiles")
        if not (0.0 <= lo_pct < hi_pct <= 100.0):
            raise ValueError("need 0 <= lo_pct < hi_pct <= 100")
        X = np.asarray(X, dtype=np.float32)
        ids = np.asarray(agent_ids)
        neg = -self.model.decision_function(X)

        def _q(v):
            lo, hi = float(np.percentile(v, lo_pct)), float(np.percentile(v, hi_pct))
            return (lo, hi if hi - lo > 1e-9 else lo + 1e-6)

        self.q_lo_pct, self.q_hi_pct = float(lo_pct), float(hi_pct)
        self.pooled_q = _q(neg)
        self.agent_q = {}
        report = {"pooled": {"n": int(len(neg)), "q": self.pooled_q}}
        for a in sorted(set(ids.tolist())):
            v = neg[ids == a]
            if len(v) >= min_samples:
                self.agent_q[a] = _q(v)
                report[a] = {"n": int(len(v)), "q": self.agent_q[a]}
            else:
                report[a] = {"n": int(len(v)), "q": "pooled (too few windows)"}
        return report

    def set_norm_mode(self, mode: str) -> None:
        if mode not in ("minmax", "quantile"):
            raise ValueError(f"unknown if_norm mode: {mode}")
        if mode == "quantile" and self.pooled_q is None:
            raise RuntimeError("if_norm=quantile but no quantiles in model "
                               "- run tools/calibrate_if_quantiles.py first")
        self.norm_mode = mode
        logger.info(f"IsolationForest normalisation: {mode}"
                    + (f" (p{self.q_lo_pct}->0, p{self.q_hi_pct}->1, "
                       f"{len(self.agent_q)} per-agent)" if mode == "quantile" else ""))

    # ---------------------------------------------------------------- score
    def score(self, features: np.ndarray, agent_id: Optional[str] = None) -> float:
        """A_IF in [0, 1]: 0 = normal, 1 = maximally anomalous.
        Unfitted model returns 0.0 (fail safe)."""
        if not self.is_fitted:
            logger.warning("IsolationForest not fitted — returning 0.0")
            return 0.0
        features = np.array(features, dtype=np.float32).reshape(1, -1)
        if features.shape[1] != 8:
            logger.error(f"Expected 8 features, got {features.shape[1]}")
            return 0.0
        raw = self.model.decision_function(features)
        return float(self._raw_to_normalised(raw, agent_id)[0])

    def score_batch(self, X: np.ndarray,
                    agent_ids: Optional[Sequence[str]] = None) -> np.ndarray:
        """Score multiple vectors. agent_ids (optional) is per-row."""
        if not self.is_fitted:
            return np.zeros(len(X))
        raw = self.model.decision_function(X)
        if agent_ids is None or self.norm_mode != "quantile":
            return self._raw_to_normalised(raw, None)
        ids = list(agent_ids)
        return np.array([self._raw_to_normalised(raw[i:i+1], ids[i])[0]
                         for i in range(len(raw))])

    def _minmax(self, raw: np.ndarray) -> np.ndarray:
        negated = -raw
        neg_train_min = -self.train_max
        neg_train_max = -self.train_min
        rng = max(neg_train_max - neg_train_min, 1e-8)
        return np.clip((negated - neg_train_min) / rng, 0.0, 1.0)

    def _raw_to_normalised(self, raw: np.ndarray,
                           agent_id: Optional[str] = None) -> np.ndarray:
        """Raw decision_function (positive = normal) -> [0,1] anomaly score."""
        if self.norm_mode == "quantile" and self.pooled_q is not None:
            lo, hi = self.agent_q.get(agent_id, self.pooled_q)
            return np.clip((-raw - lo) / max(hi - lo, 1e-9), 0.0, 1.0)
        return self._minmax(raw)

    # -------------------------------------------------------------- persist
    def save(self, path: str) -> None:
        if not self.is_fitted:
            raise RuntimeError("Cannot save unfitted model")
        save_path = Path(path)
        save_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "model":              self.model,
            "train_min":          self.train_min,
            "train_max":          self.train_max,
            "n_estimators":       self.n_estimators,
            "contamination":      self.contamination,
            "random_state":       self.random_state,
            "n_training_samples": self.n_training_samples,
            "q_lo_pct":           self.q_lo_pct,
            "q_hi_pct":           self.q_hi_pct,
            "pooled_q":           self.pooled_q,
            "agent_q":            self.agent_q,
        }
        with open(save_path, "wb") as f:
            pickle.dump(payload, f)
        logger.success(f"Isolation Forest saved: {save_path}")

    @classmethod
    def load(cls, path: str) -> "IsolationForestModel":
        with open(path, "rb") as f:
            payload = pickle.load(f)
        inst = cls(n_estimators=payload["n_estimators"],
                   contamination=payload["contamination"],
                   random_state=payload["random_state"])
        inst.model              = payload["model"]
        inst.train_min          = payload["train_min"]
        inst.train_max          = payload["train_max"]
        inst.is_fitted          = True
        inst.n_training_samples = payload["n_training_samples"]
        inst.q_lo_pct           = payload.get("q_lo_pct")
        inst.q_hi_pct           = payload.get("q_hi_pct")
        inst.pooled_q           = payload.get("pooled_q")
        inst.agent_q            = payload.get("agent_q", {}) or {}
        logger.success(
            f"Isolation Forest loaded from {path} "
            f"(trained on {inst.n_training_samples} samples; "
            f"quantiles: {'yes' if inst.pooled_q else 'no'})"
        )
        return inst

    def get_info(self) -> dict:
        return {
            "fitted":             self.is_fitted,
            "n_estimators":       self.n_estimators,
            "contamination":      self.contamination,
            "random_state":       self.random_state,
            "n_training_samples": self.n_training_samples,
            "train_min":          self.train_min,
            "train_max":          self.train_max,
            "norm_mode":          self.norm_mode,
            "q_lo_pct":           self.q_lo_pct,
            "q_hi_pct":           self.q_hi_pct,
            "n_agent_quantiles":  len(self.agent_q),
        }
