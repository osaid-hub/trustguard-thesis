"""Train feature-subset Isolation Forests for the baseline comparison, from the
SAME frozen-calibration training data as full TrustGuard.
  full   = all 8 features (TrustGuard)
  kernel = f4,f5,f6 syscall/net/file  -> AgentSight (kernel-layer only)
  app    = f1,f2,f3,f7,f8             -> BlockA2A / BlindGuard (app-layer only)
Each stores the decision_function min/max so A_IF normalises exactly like the
production IsolationForestModel."""
import numpy as np, pickle
from sklearn.ensemble import IsolationForest

d = np.load("logs/train_data.npz"); X = d["X_if"]
SUBSETS = {"full": list(range(8)), "kernel": [3,4,5], "app": [0,1,2,6,7]}
out = {}
for name, cols in SUBSETS.items():
    Xs = X[:, cols]
    m = IsolationForest(n_estimators=200, contamination=0.02, random_state=42).fit(Xs)
    raw = m.decision_function(Xs)
    out[name] = {"model": m, "cols": cols,
                 "tmin": float(raw.min()), "tmax": float(raw.max())}
    print(f"{name:7s} cols={cols}  trained on {Xs.shape[0]} windows")
pickle.dump(out, open("layer2_trust/models/baseline_ifs.pkl", "wb"))
print("saved layer2_trust/models/baseline_ifs.pkl")
