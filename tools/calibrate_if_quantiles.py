"""Phase 7c: fit healthy quantiles for the IF score mapping - full IF AND the
kernel-only / app-only ablation IFs (same method, same rows -> fair comparison).

Uses EXACTLY the IF training rows (logs/train_data.npz -> X_if), recovering each
row's agent_id by matching it to logs/features.jsonl rows logged BEFORE the npz
was built (non-grace only). No trial / attack data can enter.

usage: venv/bin/python3 tools/calibrate_if_quantiles.py --lo 95 --hi 99.5 [--min 100] [--dry]
       --min 100000  -> pooled quantiles only (no per-agent)
"""
import argparse, json, os, pickle, sys
from collections import Counter, defaultdict
import numpy as np
sys.path.insert(0, os.getcwd())
from loguru import logger; logger.remove()
from layer2_trust.isolation_forest import IsolationForestModel

ap = argparse.ArgumentParser()
ap.add_argument("--lo", type=float, required=True)
ap.add_argument("--hi", type=float, required=True)
ap.add_argument("--min", type=int, default=100)
ap.add_argument("--dry", action="store_true")
a = ap.parse_args()

NPZ = "logs/train_data.npz"
PKL = "layer2_trust/models/isolation_forest.pkl"
BPKL = "layer2_trust/models/baseline_ifs.pkl"
X_if = np.load(NPZ)["X_if"]
cutoff = os.path.getmtime(NPZ)
key = lambda v: tuple(np.round(np.asarray(v, dtype=np.float32), 4).tolist())

pool = defaultdict(list)
for l in open("logs/features.jsonl"):
    try: r = json.loads(l)
    except Exception: continue
    if r.get("in_grace") or r.get("ts", 1e18) > cutoff: continue
    f = r.get("features")
    if f and len(f) == 8: pool[key(f)].append(r["agent_id"])

ids, missing = [], 0
for x in X_if:
    c = pool.get(key(x))
    if not c: ids.append(None); missing += 1; continue
    ids.append(c.pop(0))
if (len(X_if) - missing) / len(X_if) < 0.99:
    sys.exit(f"STOP: only {len(X_if)-missing}/{len(X_if)} rows matched")
keep = [i for i, v in enumerate(ids) if v is not None]
Xk, idk = X_if[keep], [ids[i] for i in keep]
print(f"healthy rows: {len(Xk)} | per agent: {dict(Counter(idk))}")

def quantiles(neg, ids_, lo, hi, mn):
    def q(v):
        l_, h_ = float(np.percentile(v, lo)), float(np.percentile(v, hi))
        return (l_, h_ if h_ - l_ > 1e-9 else l_ + 1e-6)
    ids_ = np.asarray(ids_)
    per = {ag: q(neg[ids_ == ag]) for ag in sorted(set(ids_)) if (ids_ == ag).sum() >= mn}
    return q(neg), per

def qmap(neg, ids_, pooled, per):
    out = np.empty(len(neg))
    for i, ag in enumerate(ids_):
        lo, hi = per.get(ag, pooled)
        out[i] = np.clip((neg[i] - lo) / max(hi - lo, 1e-9), 0, 1)
    return out

def summ(tag, s):
    print(f"  {tag:<22} mean={s.mean():.3f} p95={np.percentile(s,95):.3f} "
          f"p99={np.percentile(s,99):.3f} frac>0.5={np.mean(s>0.5):.3f}")

# --- full IF ---
m = IsolationForestModel.load(PKL)
rep = m.fit_quantiles(Xk, idk, a.lo, a.hi, a.min)
print(f"full IF: per-agent quantiles for {len(m.agent_q)} agents, pooled={m.pooled_q}")
m.set_norm_mode("quantile"); summ("full  quantile", m.score_batch(Xk, idk))
m.set_norm_mode("minmax");   summ("full  minmax", m.score_batch(Xk))

# --- ablation IFs (same rows, same quantile method) ---
B = pickle.load(open(BPKL, "rb"))
for name, b in B.items():
    raw = b["model"].decision_function(Xk[:, b["cols"]])
    pooled, per = quantiles(-raw, idk, a.lo, a.hi, a.min)
    b["q_pooled"], b["q_agent"], b["q_pct"] = pooled, per, (a.lo, a.hi)
    summ(f"{name:<6} quantile", qmap(-raw, idk, pooled, per))
    summ(f"{name:<6} minmax", np.clip((b["tmax"] - raw) / max(b["tmax"] - b["tmin"], 1e-9), 0, 1))

if a.dry:
    print("dry run - nothing written")
else:
    m.save(PKL)
    pickle.dump(B, open(BPKL, "wb"))
    print(f"quantiles saved into {PKL} and {BPKL} (forests unchanged)")
