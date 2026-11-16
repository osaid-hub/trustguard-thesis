"""
TrustGuard LSTM Temporal Model — Phase 5 redesign.

Unsupervised NEXT-WINDOW PREDICTOR (replaces the old supervised classifier,
which was trained on baseline-plus-noise labelled as 'drift' and therefore
fired on healthy agents). The LSTM predicts window t from windows t-10..t-1;
D_LSTM is the normalised prediction error. Trained on healthy sequences only —
no attack labels. Healthy behaviour predicts well (low error -> low D_LSTM);
anomalies predict badly (high error -> high D_LSTM).

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import numpy as np
import torch
import torch.nn as nn
from collections import deque
from pathlib import Path
from typing import Dict, Optional
from loguru import logger

LSTM_SEED = 42
torch.manual_seed(LSTM_SEED)

SEQUENCE_LENGTH = 10   # windows of history used to predict the next window
INPUT_SIZE      = 8
HIDDEN_SIZE     = 64
NUM_LAYERS      = 2


class TrustLSTM(nn.Module):
    """Predicts the next 8-feature window from a sequence of SEQUENCE_LENGTH
    windows. Linear output (regression), NOT a sigmoid classifier."""

    def __init__(self, input_size=INPUT_SIZE, hidden_size=HIDDEN_SIZE,
                 num_layers=NUM_LAYERS):
        super().__init__()
        self.input_size  = input_size
        self.hidden_size = hidden_size
        self.num_layers  = num_layers
        self.lstm = nn.LSTM(input_size=input_size, hidden_size=hidden_size,
                            num_layers=num_layers, batch_first=True,
                            dropout=0.2 if num_layers > 1 else 0.0)
        self.fc      = nn.Linear(hidden_size, 32)
        self.relu    = nn.ReLU()
        self.dropout = nn.Dropout(0.2)
        self.out     = nn.Linear(32, input_size)   # predict next window (8 dims)

    def forward(self, x):
        lstm_out, _ = self.lstm(x)
        last = lstm_out[:, -1, :]
        h = self.dropout(self.relu(self.fc(last)))
        return self.out(h)                          # (batch, 8), no activation


class LSTMDriftDetector:
    """Per-agent sliding window + next-window-prediction scoring."""

    def __init__(self, sequence_length=SEQUENCE_LENGTH, input_size=INPUT_SIZE,
                 hidden_size=HIDDEN_SIZE, num_layers=NUM_LAYERS, device=None):
        self.sequence_length = sequence_length
        self.input_size      = input_size
        self.device = torch.device(device) if device else torch.device(
            "cuda" if torch.cuda.is_available() else "cpu")
        logger.info(f"LSTM using device: {self.device}")
        self.model = TrustLSTM(input_size, hidden_size, num_layers).to(self.device)
        self.model.eval()
        self.is_trained = False
        # error-normalisation bounds (set during training on healthy data)
        self.err_lo = 0.0
        self.err_hi = 1.0
        # need sequence_length inputs + 1 actual window to score
        self._histlen = sequence_length + 1
        self._history: Dict[str, deque] = {}
        self._warmup_complete: Dict[str, bool] = {}

    def reset_sequences(self) -> None:
        for aid in list(self._history.keys()):
            self._history[aid].clear()
            self._warmup_complete[aid] = False
        logger.info(f"LSTM: reset_sequences() — {len(self._history)} agents "
                    f"cleared, re-entering cold-start")

    def update_history(self, agent_id: str, features: np.ndarray) -> None:
        if agent_id not in self._history:
            self._history[agent_id] = deque(maxlen=self._histlen)
            self._warmup_complete[agent_id] = False
            logger.info(f"LSTM: initialised history for {agent_id}")
        self._history[agent_id].append(np.asarray(features, dtype=np.float32).copy())
        if (not self._warmup_complete[agent_id] and
                len(self._history[agent_id]) >= self._histlen):
            self._warmup_complete[agent_id] = True
            logger.info(f"LSTM: warm-up complete for {agent_id}")

    def _error(self, seq_in: np.ndarray, actual: np.ndarray) -> float:
        t = torch.FloatTensor(seq_in).unsqueeze(0).to(self.device)  # (1,10,8)
        self.model.eval()
        with torch.no_grad():
            pred = self.model(t).cpu().numpy()[0]                    # (8,)
        return float(np.mean((pred - actual) ** 2))                 # MSE

    def score(self, agent_id: str) -> float:
        if agent_id not in self._history:
            return 0.0
        if not self._warmup_complete.get(agent_id, False):
            return 0.0
        if not self.is_trained:
            return 0.0
        h = list(self._history[agent_id])
        seq_in = np.stack(h[:self.sequence_length])    # windows t-10..t-1
        actual = h[self.sequence_length]               # window t
        err = self._error(seq_in, actual)
        rng = max(self.err_hi - self.err_lo, 1e-9)
        return float(min(max((err - self.err_lo) / rng, 0.0), 1.0))

    def train_predictor(self, X_seq: np.ndarray, y_next: np.ndarray,
                        epochs: int = 60, batch_size: int = 64,
                        lr: float = 0.001) -> dict:
        logger.info(f"Training LSTM predictor: {X_seq.shape[0]} sequences, "
                    f"{epochs} epochs")
        self.model.train()
        opt = torch.optim.Adam(self.model.parameters(), lr=lr)
        crit = nn.MSELoss()
        X = torch.FloatTensor(X_seq).to(self.device)
        Y = torch.FloatTensor(y_next).to(self.device)
        n = X.shape[0]
        hist = {"loss": []}
        for ep in range(epochs):
            perm = torch.randperm(n)
            X, Y = X[perm], Y[perm]
            tot = 0.0
            for i in range(0, n, batch_size):
                xb, yb = X[i:i+batch_size], Y[i:i+batch_size]
                opt.zero_grad()
                loss = crit(self.model(xb), yb)
                loss.backward(); opt.step()
                tot += loss.item() * len(xb)
            hist["loss"].append(tot / n)
            if (ep + 1) % 10 == 0:
                logger.info(f"Epoch [{ep+1}/{epochs}] MSE={hist['loss'][-1]:.6f}")
        self.model.eval()
        # healthy prediction-error distribution -> normalisation bounds
        with torch.no_grad():
            preds = self.model(torch.FloatTensor(X_seq).to(self.device)).cpu().numpy()
        errs = np.mean((preds - y_next) ** 2, axis=1)
        self.err_lo = float(np.percentile(errs, 95))   # 95% of healthy -> ~0
        self.err_hi = float(np.percentile(errs, 99.9)) # tail -> up to 1
        if self.err_hi - self.err_lo < 1e-9:
            self.err_hi = self.err_lo + 1e-6
        self.is_trained = True
        logger.success(f"LSTM predictor trained: final MSE={hist['loss'][-1]:.6f}, "
                       f"err_lo(p95)={self.err_lo:.6f}, err_hi(p99.9)={self.err_hi:.6f}")
        # report what healthy D_LSTM would look like
        d = np.clip((errs - self.err_lo) / max(self.err_hi - self.err_lo, 1e-9), 0, 1)
        logger.info(f"healthy D_LSTM: mean={d.mean():.3f} p99={np.percentile(d,99):.3f} "
                    f"frac>0.5={np.mean(d>0.5):.3f}")
        return hist

    def save(self, path: str) -> None:
        p = Path(path); p.parent.mkdir(parents=True, exist_ok=True)
        torch.save({
            "model_state_dict": self.model.state_dict(),
            "sequence_length": self.sequence_length,
            "input_size": self.input_size,
            "hidden_size": self.model.hidden_size,
            "num_layers": self.model.num_layers,
            "is_trained": self.is_trained,
            "err_lo": self.err_lo, "err_hi": self.err_hi,
            "kind": "next_window_predictor", "lstm_seed": LSTM_SEED,
        }, p)
        logger.success(f"LSTM model saved: {p}")

    @classmethod
    def load(cls, path: str) -> "LSTMDriftDetector":
        ck = torch.load(path, map_location="cpu")
        inst = cls(sequence_length=ck["sequence_length"], input_size=ck["input_size"],
                   hidden_size=ck["hidden_size"], num_layers=ck["num_layers"])
        inst.model.load_state_dict(ck["model_state_dict"])
        inst.model.eval()
        inst.is_trained = ck.get("is_trained", True)
        inst.err_lo = ck.get("err_lo", 0.0)
        inst.err_hi = ck.get("err_hi", 1.0)
        logger.success(f"LSTM predictor loaded from {path} "
                       f"(err_lo={inst.err_lo:.5f}, err_hi={inst.err_hi:.5f})")
        return inst
