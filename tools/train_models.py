"""Phase 5: retrain IF on healthy features; train the next-window LSTM predictor.
Writes layer2_trust/models/{isolation_forest.pkl, lstm_weights.pt}."""
import numpy as np
from layer2_trust.isolation_forest import IsolationForestModel
from layer2_trust.lstm_model import LSTMDriftDetector

d = np.load("logs/train_data.npz")
X_if, X_seq, y_next = d["X_if"], d["X_seq"], d["y_next"]
print(f"IF train: {X_if.shape} | LSTM train: {X_seq.shape} -> {y_next.shape}")

# --- Isolation Forest ---
iff = IsolationForestModel(n_estimators=200, contamination=0.02, random_state=42)
iff.fit(X_if)
a = iff.score_batch(X_if)
print(f"A_IF on healthy training: mean={a.mean():.3f} p99={np.percentile(a,99):.3f} "
      f"frac>0.75={np.mean(a>0.75):.3f}")
iff.save("layer2_trust/models/isolation_forest.pkl")

# --- LSTM next-window predictor ---
lstm = LSTMDriftDetector()
lstm.train_predictor(X_seq, y_next, epochs=60, batch_size=64, lr=0.001)
lstm.save("layer2_trust/models/lstm_weights.pt")
print("done.")
