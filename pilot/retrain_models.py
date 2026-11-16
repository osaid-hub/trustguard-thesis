"""
TrustGuard Model Retraining
Retrains Isolation Forest and LSTM on real baseline data
collected from live agents.

Run after collect_baseline.py completes.
Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import json
import numpy as np
from pathlib import Path
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')

from layer2_trust.isolation_forest import IsolationForestModel
from layer2_trust.lstm_model import LSTMDriftDetector
from layer2_trust.feature_extractor import FEATURE_NAMES

BASELINE_PATH = Path("pilot/baseline_data.json")
IF_PATH       = "layer2_trust/models/isolation_forest.pkl"
LSTM_PATH     = "layer2_trust/models/lstm_weights.pt"


def load_baseline() -> dict:
    """Load baseline feature data from disk."""
    if not BASELINE_PATH.exists():
        raise FileNotFoundError(
            f"No baseline data at {BASELINE_PATH} — "
            f"run collect_baseline.py first"
        )

    with open(BASELINE_PATH) as f:
        data = json.load(f)

    metadata = data["metadata"]
    logger.info(f"Baseline data loaded:")
    logger.info(f"  Agents: {metadata['agents']}")
    logger.info(f"  Windows per agent: {metadata['windows_per_agent']}")
    logger.info(f"  Feature names: {metadata['feature_names']}")

    return data


def retrain_isolation_forest(features_by_agent: dict) -> IsolationForestModel:
    """Retrain Isolation Forest on real agent baseline data."""
    logger.info("=" * 50)
    logger.info("Retraining Isolation Forest on real data...")

    # Combine features from all agents
    all_features = []
    for agent_id, feature_vecs in features_by_agent.items():
        agent_array = np.array(feature_vecs, dtype=np.float32)
        all_features.append(agent_array)
        logger.info(
            f"  {agent_id}: {len(feature_vecs)} windows, "
            f"mean={agent_array.mean(axis=0).round(4)}"
        )

    X_train = np.vstack(all_features)
    logger.info(f"Total training samples: {X_train.shape[0]}")
    logger.info(f"Feature shape: {X_train.shape}")

    # Train
    if_model = IsolationForestModel(
        n_estimators=100,
        contamination=0.05,
        random_state=42
    )
    if_model.fit(X_train)
    if_model.save(IF_PATH)

    # Verify on training data
    sample_scores = []
    for vec in X_train[:20]:
        score = if_model.score(vec)
        sample_scores.append(score)

    logger.success(
        f"IF retrained: "
        f"mean A_IF on training data = {np.mean(sample_scores):.4f} "
        f"(expect low — these are normal)"
    )

    return if_model


def retrain_lstm(features_by_agent: dict) -> LSTMDriftDetector:
    """Retrain LSTM on real agent baseline sequences."""
    logger.info("=" * 50)
    logger.info("Retraining LSTM on real data...")

    lstm = LSTMDriftDetector(
        sequence_length=10,
        input_size=8,
        hidden_size=64,
        num_layers=2
    )

    # Convert to numpy arrays
    baseline_np = {
        agent_id: [np.array(v, dtype=np.float32) for v in vecs]
        for agent_id, vecs in features_by_agent.items()
    }

    # Generate training sequences
    X_train, y_train = lstm.generate_training_data_from_baseline(
        baseline_np,
        noise_std=0.15
    )

    if len(X_train) == 0:
        logger.error("Not enough data for LSTM training — collect more baseline")
        return lstm

    logger.info(
        f"LSTM training data: {len(X_train)} sequences "
        f"({int(y_train.sum())} anomalous, "
        f"{int((1-y_train).sum())} normal)"
    )

    # Train with more epochs now that we have real data
    history = lstm.train_model(
        X_train, y_train,
        epochs=50,
        batch_size=32,
        lr=0.001
    )

    lstm.save(LSTM_PATH)

    logger.success(
        f"LSTM retrained: "
        f"final loss={history['loss'][-1]:.4f}, "
        f"accuracy={history['accuracy'][-1]:.4f}"
    )

    return lstm


def verify_models(if_model: IsolationForestModel,
                  features_by_agent: dict) -> None:
    """Quick sanity check — normal data should score low."""
    logger.info("=" * 50)
    logger.info("Verifying retrained models...")

    for agent_id, feature_vecs in features_by_agent.items():
        # Sample 10 windows
        sample = np.array(feature_vecs[:10], dtype=np.float32)

        scores = [if_model.score(vec) for vec in sample]
        mean_score = np.mean(scores)

        status = "✓ GOOD" if mean_score < 0.3 else "⚠ HIGH — may need more data"
        logger.info(
            f"  {agent_id}: mean A_IF = {mean_score:.4f} "
            f"on normal data → {status}"
        )

    logger.info("")
    logger.info("Models are ready. You can now run main.py with real scoring.")
    logger.info("Normal agents should maintain T_score > 0.80")


if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("TrustGuard Model Retraining")
    logger.info("=" * 60)

    # Load baseline data
    data = load_baseline()
    features_by_agent = data["features"]

    # Retrain both models
    if_model = retrain_isolation_forest(features_by_agent)
    lstm      = retrain_lstm(features_by_agent)

    # Verify
    verify_models(if_model, features_by_agent)

    logger.success("Retraining complete — models saved to layer2_trust/models/")
