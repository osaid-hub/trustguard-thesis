"""
TrustGuard Trust Score Fusion
Combines A_IF (Isolation Forest) and D_LSTM (LSTM) into
a single trust score T_score using weighted fusion.

Formula (Chapter 3, Section 3.7.4, adapted from Zehra et al. 2025):
    T_score = α(1 - A_IF) + (1 - α)(1 - D_LSTM)

Where:
    A_IF   = Isolation Forest anomaly score [0,1], 0=normal 1=anomalous
    D_LSTM = LSTM temporal drift score [0,1], 0=no drift 1=max drift
    α      = fusion weight, calibrated in Pilot 1 (default 0.5)
    T_score = trust score [0,1], 1=fully trusted 0=fully untrusted

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import numpy as np
from typing import Dict, Optional
from loguru import logger


def compute_trust_score(A_IF:  float,
                        D_LSTM: float,
                        alpha:  float = 0.5) -> float:
    """
    Compute fused trust score from Isolation Forest and LSTM scores.

    Args:
        A_IF:   Isolation Forest anomaly score [0, 1]
        D_LSTM: LSTM temporal drift score [0, 1]
        alpha:  fusion weight [0, 1]
                alpha=1.0 → pure Isolation Forest (ablation: Layer 3 only)
                alpha=0.0 → pure LSTM (ablation: temporal only)
                alpha=0.5 → equal weight (default before calibration)

    Returns:
        T_score in [0, 1]
        Close to 1.0 = agent is trustworthy
        Close to 0.0 = agent is anomalous / shadow agent suspected
    """
    # Input validation
    A_IF   = float(np.clip(A_IF,   0.0, 1.0))
    D_LSTM = float(np.clip(D_LSTM, 0.0, 1.0))
    alpha  = float(np.clip(alpha,  0.0, 1.0))

    T_score = alpha * (1.0 - A_IF) + (1.0 - alpha) * (1.0 - D_LSTM)

    return float(np.clip(T_score, 0.0, 1.0))


def compute_trust_score_batch(A_IF_array:   np.ndarray,
                               D_LSTM_array: np.ndarray,
                               alpha:        float = 0.5) -> np.ndarray:
    """
    Vectorised trust score computation for multiple agents.
    Used in statistical analysis and ablation study.
    """
    A_IF_arr   = np.clip(np.array(A_IF_array,   dtype=float), 0.0, 1.0)
    D_LSTM_arr = np.clip(np.array(D_LSTM_array, dtype=float), 0.0, 1.0)

    T_scores = alpha * (1.0 - A_IF_arr) + (1.0 - alpha) * (1.0 - D_LSTM_arr)
    return np.clip(T_scores, 0.0, 1.0)


class TrustFusionEngine:
    """
    Stateful trust fusion engine for the main evaluation loop.
    Tracks fusion history per agent for dashboard visualisation
    and ablation study analysis.
    """

    def __init__(self, alpha: float = 0.5):
        self.alpha = alpha
        self._history: Dict[str, list] = {}
        logger.info(f"TrustFusionEngine initialised: alpha={alpha}")

    def update(self,
               agent_id: str,
               A_IF:     float,
               D_LSTM:   float) -> Dict:
        """
        Compute and record trust score for one agent.

        Returns dict with all scores for logging and dashboard.
        """
        T_score = compute_trust_score(A_IF, D_LSTM, self.alpha)

        record = {
            "agent_id": agent_id,
            "A_IF":     round(A_IF,   6),
            "D_LSTM":   round(D_LSTM, 6),
            "T_score":  round(T_score, 6),
            "alpha":    self.alpha
        }

        if agent_id not in self._history:
            self._history[agent_id] = []
        self._history[agent_id].append(T_score)

        return record

    def get_history(self, agent_id: str) -> list:
        """Return full T_score history for an agent."""
        return self._history.get(agent_id, [])

    def set_alpha(self, alpha: float) -> None:
        """Update fusion weight — used during Pilot 1 calibration."""
        self.alpha = float(np.clip(alpha, 0.0, 1.0))
        logger.info(f"TrustFusion alpha updated to {self.alpha}")

    def ablation_scores(self,
                         A_IF:   float,
                         D_LSTM: float) -> Dict:
        """
        Compute trust scores under all ablation conditions.
        Used in Chapter 5 ablation study analysis.
        """
        return {
            "full_trustguard":  compute_trust_score(A_IF, D_LSTM, self.alpha),
            "layer2_only":      compute_trust_score(A_IF, D_LSTM, 1.0),
            "lstm_only":        compute_trust_score(A_IF, D_LSTM, 0.0),
            "alpha_0.3":        compute_trust_score(A_IF, D_LSTM, 0.3),
            "alpha_0.4":        compute_trust_score(A_IF, D_LSTM, 0.4),
            "alpha_0.5":        compute_trust_score(A_IF, D_LSTM, 0.5),
            "alpha_0.6":        compute_trust_score(A_IF, D_LSTM, 0.6),
            "alpha_0.7":        compute_trust_score(A_IF, D_LSTM, 0.7),
            "alpha_0.8":        compute_trust_score(A_IF, D_LSTM, 0.8),
        }
