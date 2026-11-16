"""Build IF + LSTM training data from logs/features.jsonl.
With --since <epoch>, keep only windows logged at/after that time — used to
restrict training to windows produced under the frozen calibration."""
import json, sys, numpy as np
from collections import defaultdict

SEQ, GAP_S = 10, 30.0
since = 0.0
if len(sys.argv) >= 3 and sys.argv[1] == "--since":
    since = float(sys.argv[2])

rows = []
for l in open("logs/features.jsonl"):
    l = l.strip()
    if not l:
        continue
    try:
        r = json.loads(l)
    except Exception:
        continue
    if r.get("in_grace"):
        continue
    if r.get("ts", 0) < since:
        continue
    f = r.get("features")
    if not f or len(f) != 8:
        continue
    rows.append(r)

print(f"usable windows (since={since:.0f}): {len(rows)}")
groups = defaultdict(list)
for r in rows:
    groups[(r["agent_id"], r.get("reset_id", ""))].append(r)

X_if, X_seq, y_next = [], [], []
runs = 0
for lst in groups.values():
    lst.sort(key=lambda r: (r.get("cycle", 0), r["ts"]))
    subs, cur = [], [lst[0]]
    for a, b in zip(lst, lst[1:]):
        (subs.append(cur) or (cur := [b])) if b["ts"] - a["ts"] > GAP_S else cur.append(b)
    subs.append(cur)
    for run in subs:
        runs += 1
        feats = [np.array(r["features"], dtype=np.float32) for r in run]
        X_if.extend(feats)
        for i in range(len(feats) - SEQ):
            X_seq.append(np.stack(feats[i:i+SEQ])); y_next.append(feats[i+SEQ])

X_if = np.array(X_if, dtype=np.float32)
X_seq = np.array(X_seq, dtype=np.float32) if X_seq else np.zeros((0, SEQ, 8), np.float32)
y_next = np.array(y_next, dtype=np.float32) if y_next else np.zeros((0, 8), np.float32)
np.savez("logs/train_data.npz", X_if=X_if, X_seq=X_seq, y_next=y_next)
print(f"runs={runs} X_if={X_if.shape} X_seq={X_seq.shape} y_next={y_next.shape}")
print("mean:", np.round(X_if.mean(axis=0), 3).tolist() if len(X_if) else "none")
