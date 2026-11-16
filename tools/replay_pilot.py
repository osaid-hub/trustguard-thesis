"""Phase 7 step 2: offline PILOT replay + calibration grid.

Everything is recomputed from logs/features.jsonl with the frozen models:
  A_IF   : frozen IF (minmax or quantile map), same zero-feature guard as main.py
  D_LSTM : frozen LSTM predictor, history reset per trial exactly as live
  policy : the REAL layer2_trust PolicyTranslator (incl. k-of-n)
Kernel-only / app-only ablations get the SAME search space -> fair comparison.

Where logs/scores.jsonl exists (run B), the replay is checked window-by-window
against the live A_IF, D_LSTM and TIER.

  --validate : Phase 6 settings only; compare with audit-log outcomes per run.
  (default)  : grid search; choose by max TPR s.t. FPR <= --fpr-max.
PILOT DATA ONLY. Final numbers come from a fresh, frozen live run.
"""
import argparse, csv, glob, json, os, pickle, statistics, sys
from collections import defaultdict, Counter
import numpy as np, yaml
sys.path.insert(0, os.getcwd())
from loguru import logger; logger.remove()
from layer2_trust.isolation_forest import IsolationForestModel
from layer2_trust.lstm_model import LSTMDriftDetector
from layer2_trust.policy_translator import PolicyTranslator

ap = argparse.ArgumentParser()
ap.add_argument("--since", type=float, required=True)
ap.add_argument("--until", type=float, default=1e18)
ap.add_argument("--split", type=float, default=None, help="boundary between runs (per-run report)")
ap.add_argument("--validate", action="store_true")
ap.add_argument("--fpr-max", type=float, default=0.10)
a = ap.parse_args()

C = yaml.safe_load(open("config/trustguard_config.yaml"))
pt = C["policy_translator"]
DUP, DDN, HOLD = pt["delta_up"], pt["delta_down"], float(pt["hold_period_seconds"])
BETA, TLO = pt["ema_beta"], pt["theta_low"]
OBS = float(yaml.safe_load(open("config/trial_config.yaml"))["trial"]["observation_seconds"])

def jl(path):
    for l in open(path):
        l = l.strip()
        if not l: continue
        try: yield json.loads(l)
        except Exception: continue

def wilson(k, n, z=1.96):
    if n == 0: return (0.0, 0.0)
    p = k / n; d = 1 + z*z/n; c = p + z*z/(2*n)
    h = z * ((p*(1-p)/n + z*z/(4*n*n)) ** 0.5)
    return ((c-h)/d, (c+h)/d)

# ---------------------------------------------------------------- trials
trials = []
for f in glob.glob("evaluation/runs/*/*.json"):
    try: t = json.load(open(f))
    except Exception: continue
    if not isinstance(t, dict) or "trial_id" not in t: continue
    try: tts = int(str(t["trial_id"]).split("_")[-1])
    except Exception: continue
    if a.since <= tts < a.until and t.get("valid"):
        t["_run"] = "all" if a.split is None else ("A" if tts < a.split else "B")
        trials.append(t)
ATK = [t for t in trials if not t.get("benign")]
BEN = [t for t in trials if t.get("benign")]
rids = {t["reset_id"] for t in trials}
print(f"pilot trials: {len(ATK)} attack, {len(BEN)} benign")
if not ATK or not BEN: sys.exit("no trials in range")

def comp(t):
    pa = t.get("per_agent_detection") or {t["target"]: {"infected_at_ns": t["t_inject"] * 1e9}}
    return {ag: d["infected_at_ns"] / 1e9 for ag, d in pa.items()}

# ---------------------------------------------------------------- windows
W = defaultdict(list)
for r in jl("logs/features.jsonl"):
    if r.get("in_grace") or r.get("reset_id") not in rids: continue
    f = r.get("features")
    if f and len(f) == 8: W[(r["reset_id"], r["agent_id"])].append((r["cycle"], r["ts"], f))
W = {k: sorted(v) for k, v in W.items()}
# Use LIVE timestamps (baseline_tiers.jsonl) where available, so time-based policy
# rules (sustained-for-H) replay exactly as live; verified 100% window agreement.
_LTS = {}
if os.path.exists("logs/baseline_tiers.jsonl"):
    for r in jl("logs/baseline_tiers.jsonl"):
        if r.get("in_grace") or r.get("reset_id") not in rids: continue
        _LTS[(r["reset_id"], r["agent_id"], r["cycle"])] = r["ts"]
_n_live = sum(1 for k, v in W.items() for c, ts, f in v if (k[0], k[1], c) in _LTS)
W = {k: [(c, _LTS.get((k[0], k[1], c), ts), f) for c, ts, f in v] for k, v in W.items()}
print(f"live timestamps applied to {_n_live}/{sum(len(v) for v in W.values())} windows")
LIVE = {}
for r in jl("logs/scores.jsonl"):
    if r.get("in_grace") or r.get("reset_id") not in rids: continue
    LIVE[(r["reset_id"], r["agent_id"], r["cycle"])] = (r["A_IF"], r["D_LSTM"], r.get("tier"))
agents_of = defaultdict(set)
for (rid, ag) in W: agents_of[rid].add(ag)
print(f"windows: {sum(len(v) for v in W.values())} over {len(W)} agent-trials "
      f"(live-logged windows available: {len(LIVE)})")

# ---------------------------------------------------------------- scores
M = IsolationForestModel.load("layer2_trust/models/isolation_forest.pkl")
B = pickle.load(open("layer2_trust/models/baseline_ifs.pkl", "rb"))
L = LSTMDriftDetector.load("layer2_trust/models/lstm_weights.pt")
TS, D, CYC = {}, {}, {}
AF = {"minmax": {}, "quantile": {}}
AB = {d: {"minmax": {}, "quantile": {}} for d in ("kernel", "app")}
for key, rows in W.items():
    ag = key[1]
    X = np.array([r[2] for r in rows], dtype=np.float32)
    TS[key] = np.array([r[1] for r in rows]); CYC[key] = [r[0] for r in rows]
    L.reset_sequences(); d = []
    for x in X:
        L.update_history("x", x); d.append(L.score("x"))
    D[key] = np.array(d)
    guard = np.abs(X[:, [0, 1, 3, 7]]).sum(axis=1) < 0.001
    for norm in ("minmax", "quantile"):
        M.set_norm_mode(norm)
        A = M.score_batch(X, [ag] * len(X)); A[guard] = 0.0
        AF[norm][key] = A
    for det in ("kernel", "app"):
        b = B[det]; raw = b["model"].decision_function(X[:, b["cols"]])
        AB[det]["minmax"][key] = np.clip((b["tmax"] - raw) / max(b["tmax"] - b["tmin"], 1e-9), 0, 1)
        lo, hi = b["q_agent"].get(ag, b["q_pooled"])
        AB[det]["quantile"][key] = np.clip((-raw - lo) / max(hi - lo, 1e-9), 0, 1)

def series(det, norm, alpha):
    if det == "full":
        return {k: alpha * (1 - AF[norm][k]) + (1 - alpha) * (1 - D[k]) for k in W}
    return {k: 1 - AB[det][norm][k] for k in W}

def mk(thi, k, n):
    return PolicyTranslator(theta_high=thi, theta_low=min(TLO, thi - 0.1), delta_up=DUP,
                            delta_down=DDN, hold_period=HOLD, ema_beta=BETA,
                            escalation_k=k, escalation_n=n)

RANK = {"MONITOR": 0, "THROTTLE": 1, "QUARANTINE": 2}
def first_esc(T, ts, thi, k, n, start, end):
    """First ESCALATION transition (tier rank increases) with start <= ts <= end,
    matching the live judge (ENFORCEMENT_CHANGE inside the observation window)."""
    p = mk(thi, k, n); prev = 0
    for Ti, ti in zip(T, ts):
        if ti > end: break
        tier, _ = p.update("x", float(Ti), float(ti))
        r = RANK[tier]
        if r > prev and ti >= start:
            return float(ti)
        prev = r
    return None

def evaluate(sr, thi, k, n, atk=None, ben=None):
    atk = ATK if atk is None else atk; ben = BEN if ben is None else ben
    tp, fp, ttd, per = 0, 0, [], defaultdict(lambda: [0, 0])
    for t in atk:
        hit = None
        for ag, inf in comp(t).items():
            key = (t["reset_id"], ag)
            if key not in sr: continue
            e = first_esc(sr[key], TS[key], thi, k, n, inf, t["t_inject"] + OBS)
            if e is not None: hit = e - inf if hit is None else min(hit, e - inf)
        per[t["scenario"]][1] += 1
        if hit is not None: tp += 1; ttd.append(hit); per[t["scenario"]][0] += 1
    for t in ben:
        rid = t["reset_id"]
        if any(first_esc(sr[(rid, ag)], TS[(rid, ag)], thi, k, n, t["t_ready"], t["t_ready"] + OBS) is not None
               for ag in agents_of[rid] if (rid, ag) in sr):
            fp += 1
    return tp, fp, ttd, per

def line(lab, tp, na, fp, nb, ttd):
    lo, hi = wilson(tp, na); flo, fhi = wilson(fp, nb)
    md = f"{statistics.median(ttd):.0f}s" if ttd else "-"
    return (f"{lab:<44} TPR={tp/na:.2f} [{lo:.2f},{hi:.2f}] ({tp}/{na})  "
            f"FPR={fp/nb:.2f} [{flo:.2f},{fhi:.2f}] ({fp}/{nb})  medTTD={md}")

# ---------------------------------------------------------------- validate
if a.validate:
    th, al = pt["theta_high"], C["trust_scoring"]["alpha"]
    print(f"\nconfig: θ_high={th} α={al} δ_up={DUP} δ_down={DDN} H={HOLD} β={BETA} θ_low={TLO}")
    # window-level fidelity vs live logs (run B)
    dA, dD, tier_ok, tier_n = [], [], 0, 0
    sr = series("full", "minmax", al)
    for key in W:
        cyc = CYC[key]
        if not any((key[0], key[1], c) in LIVE for c in cyc): continue
        p = mk(th, 0, 0)
        for i, c in enumerate(cyc):
            tier, _ = p.update("x", float(sr[key][i]), float(TS[key][i]))
            lv = LIVE.get((key[0], key[1], c))
            if lv is None: continue
            dA.append(abs(AF["minmax"][key][i] - lv[0])); dD.append(abs(D[key][i] - lv[1]))
            if lv[2] is not None: tier_n += 1; tier_ok += (tier == lv[2])
    if dA:
        dA, dD = np.array(dA), np.array(dD)
        print(f"fidelity vs live ({len(dA)} windows):")
        print(f"  |ΔA_IF|   mean={dA.mean():.5f} p99={np.percentile(dA,99):.5f} max={dA.max():.4f} frac>0.01={np.mean(dA>0.01):.4f}")
        print(f"  |ΔD_LSTM| mean={dD.mean():.5f} p99={np.percentile(dD,99):.5f} max={dD.max():.4f} frac>0.01={np.mean(dD>0.01):.4f}")
        print(f"  tier agreement: {tier_ok}/{tier_n} = {tier_ok/max(tier_n,1):.4f}")
    for run in sorted({t["_run"] for t in trials}):
        at = [t for t in ATK if t["_run"] == run]; be = [t for t in BEN if t["_run"] == run]
        tp, fp, ttd, per = evaluate(sr, th, 0, 0, at, be)
        print(f"\nrun {run}:")
        print("  " + line("OFFLINE full minmax k=0", tp, len(at), fp, len(be), ttd))
        atp = sum(bool(t["detected"]) for t in at); afp = sum(bool(t["false_positive"]) for t in be)
        print(f"  AUDIT                                        TPR={atp/len(at):.2f} ({atp}/{len(at)})  "
              f"FPR={afp/len(be):.2f} ({afp}/{len(be)})")
        agree = sum((bool(t["detected"]) == (any(first_esc(sr[(t['reset_id'], g)], TS[(t['reset_id'], g)], th, 0, 0, i, t["t_inject"] + OBS) is not None
                     for g, i in comp(t).items() if (t['reset_id'], g) in sr))) for t in at)
        print(f"  per-trial attack agreement offline vs audit: {agree}/{len(at)}")
        bagree = sum((bool(t["false_positive"]) == any(
            first_esc(sr[(t["reset_id"], g)], TS[(t["reset_id"], g)], th, 0, 0, t["t_ready"], t["t_ready"] + OBS) is not None
            for g in agents_of[t["reset_id"]] if (t["reset_id"], g) in sr)) for t in be)
        print(f"  per-trial benign agreement offline vs audit: {bagree}/{len(be)}")
        print("  per scenario (offline):", {s: f"{v[0]}/{v[1]}" for s, v in sorted(per.items(), key=lambda x: str(x[0]))})
    sys.exit(0)

# ---------------------------------------------------------------- grid
THETAS = [round(x, 2) for x in np.arange(0.40, 0.96, 0.01)]
KN = [(0, 0), (2, 3), (2, 4), (3, 4), (3, 5)]
ALPHAS = [0.3, 0.4, 0.5, 0.6, 0.7]
rows, best = [], {}
combos = [("full", nm, al, kn) for nm in ("minmax", "quantile") for al in ALPHAS for kn in KN] + \
         [(d, nm, None, kn) for d in ("kernel", "app") for nm in ("minmax", "quantile") for kn in KN]
print(f"\ngrid: {len(combos)} detector configs x {len(THETAS)} thresholds = {len(combos)*len(THETAS)} operating points")
for i, (det, nm, al, (k, n)) in enumerate(combos):
    sr = series(det, nm, al if al is not None else 0.0)
    for th in THETAS:
        tp, fp, ttd, _ = evaluate(sr, th, k, n)
        tpr, fpr = tp / len(ATK), fp / len(BEN)
        med = statistics.median(ttd) if ttd else None
        rows.append([det, nm, al, k, n, th, tp, len(ATK), fp, len(BEN), round(tpr, 4), round(fpr, 4), med])
        if fpr <= a.fpr_max:
            cand = (tpr, -fpr, -(med or 1e9))
            if det not in best or cand > best[det][0]:
                best[det] = (cand, (nm, al, k, n, th, tp, fp, ttd))
    print(f"  [{i+1}/{len(combos)}] {det} {nm} α={al} k/n={k}/{n} done", flush=True)

out = f"evaluation/pilot_grid_{int(a.since)}.csv"
with open(out, "w", newline="") as f:
    w = csv.writer(f); w.writerow(["detector", "norm", "alpha", "k", "n", "theta_high", "tp", "n_atk",
                                   "fp", "n_ben", "tpr", "fpr", "median_ttd_s"]); w.writerows(rows)
print(f"\nall {len(rows)} operating points written to {out}")
print(f"\nBEST per detector on PILOT (max TPR s.t. FPR <= {a.fpr_max}):")
for det in ("full", "kernel", "app"):
    if det not in best: print(f"  {det}: no config meets FPR constraint"); continue
    nm, al, k, n, th, tp, fp, ttd = best[det][1]
    print("  " + line(f"{det} norm={nm} α={al} k/n={k}/{n} θ={th}", tp, len(ATK), fp, len(BEN), ttd))
print("\nPILOT numbers are optimistic (selected over many configs). Report only the fresh frozen run.")
