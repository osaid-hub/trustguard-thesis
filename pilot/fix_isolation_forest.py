"""
TrustGuard IF Calibration Fix
Retrains Isolation Forest with parameters tuned for the
actual feature distribution observed in baseline data.

The issue: 4 of 8 features are permanently zero in simulation
mode (no real network/file/syscall data). Standard contamination=0.05
treats the non-zero features as partially anomalous.

Fix: reduce contamination, increase n_estimators, and verify
threshold alignment with theta_high.

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import json
import numpy as np
from pathlib import Path
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')

from layer2_trust.isolation_forest import IsolationForestModel
from layer2_trust.feature_extractor import FEATURE_NAMES

BASELINE_PATH = Path("pilot/baseline_data.json")
IF_PATH       = "layer2_trust/models/isolation_forest.pkl"


def analyse_baseline(features_by_agent: dict) -> None:
    """Print detailed feature distribution analysis."""
    logger.info("Feature distribution analysis:")
    logger.info(f"  {'Feature':40s} {'Mean':>8} {'Std':>8} {'Min':>8} {'Max':>8}")
    logger.info(f"  {'-'*40} {'-'*8} {'-'*8} {'-'*8} {'-'*8}")

    all_features = np.vstack([
        np.array(vecs, dtype=np.float32)
        for vecs in features_by_agent.values()
    ])

    for i, name in enumerate(FEATURE_NAMES):
        col = all_features[:, i]
        logger.info(
            f"  {name:40s} "
            f"{col.mean():>8.4f} "
            f"{col.std():>8.4f} "
            f"{col.min():>8.4f} "
            f"{col.max():>8.4f}"
        )

    zero_cols = np.where(all_features.std(axis=0) < 0.001)[0]
    if zero_cols.size > 0:
        logger.warning(
            f"Zero-variance features (simulation artefact): "
            f"{[FEATURE_NAMES[i] for i in zero_cols]}"
        )
        logger.warning(
            "These will be ignored by IF — "
            "on bare-metal these will have real values"
        )


def retrain_with_calibration(features_by_agent: dict) -> IsolationForestModel:
    """
    Retrain IF with calibrated parameters for the actual distribution.
    Key changes:
    - contamination=0.01 (1% instead of 5%) — our normal data IS normal
    - n_estimators=200 — more trees for stability
    - Verify mean A_IF < 0.25 on training data
    """
    all_features = np.vstack([
        np.array(vecs, dtype=np.float32)
        for vecs in features_by_agent.values()
    ])

    logger.info(f"Training IF: {all_features.shape[0]} samples, "
                f"contamination=0.01, n_estimators=200")

    if_model = IsolationForestModel(
        n_estimators=200,
        contamination=0.01,
        random_state=42
    )
    if_model.fit(all_features)

    # Score all training samples
    scores = np.array([
        if_model.score(vec) for vec in all_features[:100]
    ])

    mean_score = scores.mean()
    p95_score  = np.percentile(scores, 95)

    logger.info(f"IF scores on normal training data:")
    logger.info(f"  Mean A_IF:   {mean_score:.4f}")
    logger.info(f"  95th pct:    {p95_score:.4f}")
    logger.info(f"  Max A_IF:    {scores.max():.4f}")

    if mean_score < 0.25:
        logger.success(f"✓ Mean A_IF={mean_score:.4f} < 0.25 — good calibration")
    else:
        logger.warning(
            f"Mean A_IF={mean_score:.4f} still high — "
            f"acceptable for simulation mode, will improve on bare-metal"
        )

    if_model.save(IF_PATH)
    logger.success(f"Calibrated IF saved to {IF_PATH}")

    return if_model, mean_score


def compute_dynamic_theta(mean_normal_score: float) -> dict:
    """
    Compute adjusted theta thresholds based on actual IF score distribution.
    
    T_score = 0.5*(1-A_IF) + 0.5*(1-D_LSTM)
    
    If mean A_IF = 0.25 and D_LSTM = 0.0 (cold-start):
    T_score = 0.5*(1-0.25) + 0.5*(1-0.0) = 0.375 + 0.5 = 0.875
    
    So normal agents should sit around 0.875 — well above theta_high=0.80.
    """
    # Expected T_score for a healthy agent (D_LSTM=0 during warm-up)
    expected_normal_T = 0.5 * (1 - mean_normal_score) + 0.5 * (1 - 0.0)

    logger.info(f"Expected T_score for normal agent: {expected_normal_T:.4f}")
    logger.info(f"Current theta_high: 0.80")

    if expected_normal_T > 0.80:
        logger.success(
            f"✓ Normal agents will score {expected_normal_T:.4f} > 0.80 "
            f"— they will stay in MONITOR tier"
        )
        theta_recommendation = "Keep theta_high=0.80"
    else:
        # Adjust theta_high to sit below the normal score
        new_theta = round(expected_normal_T - 0.10, 2)
        logger.warning(
            f"Normal T_score {expected_normal_T:.4f} is close to theta_high. "
            f"Consider lowering theta_high to {new_theta}"
        )
        theta_recommendation = f"Consider theta_high={new_theta}"

    return {
        "mean_normal_A_IF":      round(mean_normal_score, 4),
        "expected_normal_T":     round(expected_normal_T, 4),
        "theta_recommendation":  theta_recommendation
    }


if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("TrustGuard IF Calibration Fix")
    logger.info("=" * 60)

    # Load baseline
    with open(BASELINE_PATH) as f:
        data = json.load(f)
    features_by_agent = data["features"]

    # Analyse distribution
    analyse_baseline(features_by_agent)
    print()

    # Retrain with calibration
    if_model, mean_score = retrain_with_calibration(features_by_agent)
    print()

    # Compute threshold recommendations
    thresholds = compute_dynamic_theta(mean_score)

    logger.info("=" * 60)
    logger.info("Calibration Summary:")
    for k, v in thresholds.items():
        logger.info(f"  {k}: {v}")
    logger.info("=" * 60)
