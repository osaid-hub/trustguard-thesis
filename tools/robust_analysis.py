"""Robustness analysis on the FROZEN final run (tag phase7-frozen). Nothing is re-tuned.
 1. TPR at matched FPR budgets (5/10/15/20%) with stratified bootstrap CIs:
    (a) apparent  - threshold chosen on the resample (optimistic, = Table 4.16 style)
    (b) out-of-bag - threshold chosen on the resample, scored on trials NOT in it (honest)
    + paired bootstrap CI for TrustGuard minus each ablation.
 2. Threshold-free trial-level AUC from a continuous score:
    score = 1 - (lowest 3-window rolling mean of trust inside the judging window)
    with bootstrap CIs and paired CI for the AUC difference.
 3. Time-to-detection from ATTACK INJECTION (Chapter 3 definition) next to the
    infection-based TTD, from the live tiers in logs/baseline_tiers.jsonl.
Trial selection, exclusions and judging windows are copied from tools/final_analysis.py."""
import glob, json, os, re, statistics, subprocess, sys, io, contextlib
from collections import defaultdict
import numpy as np
from sklearn.metrics import roc_auc_score

E = os.path.expanduser("~/tg_evidence/"); OBS = 300.0
CUT = float(open(E + "phase7_final_cutoff.txt").read())
FROZEN = {"full": ("quantile", 0.5, 3, 5), "kernel": ("minmax", 0.0, 0, 0), "app": ("minmax", 0.0, 2, 4)}
THETA = {"full": 0.91, "kernel": 0.62, "app": 0.55}
NAME = {"full": "TrustGuard", "kernel": "Kernel-only", "app": "App-only"}
SEED, NB = 20261106, 2000
BUDGETS = [0.05, 0.10, 0.15, 0.20]
GRID = np.round(np.arange(0.20, 1.0001, 0.01), 2)

# ---------------- trial selection: identical to final_analysis.py
j = subprocess.run(["journalctl", "-o", "short-unix", "--no-pager", "_TRANSPORT=kernel", "--since", f"@{int(CUT)}"],
                   capture_output=True, text=True).stdout
LOCK = []
for l in j.splitlines():
    m = re.match(r"\s*([\d.]+) .*soft lockup.*stuck for (\d+)s", l)
    if m: e = float(m.group(1)); LOCK.append((e - int(m.group(2)), e))
ALL = []
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    try: t = json.load(open(f))
    except Exception: continue
    if not isinstance(t, dict) or "trial_id" not in t: continue
    s = int(str(t["trial_id"]).split("_")[-1])
    if s >= CUT: t["_start"] = s; ALL.append(t)
V = [t for t in ALL if t.get("valid")]
end = lambda t: (t.get("t_inject") or t.get("t_ready") or t["_start"]) + OBS
excl = {t["trial_id"] for t in V if any(a <= end(t) and b >= t["_start"] for a, b in LOCK)}
T = sorted([t for t in V if t["trial_id"] not in excl], key=lambda t: t["trial_id"])
ATK = [t for t in T if not t.get("benign")]; BEN = [t for t in T if t.get("benign")]
print(f"analysed: {len(ATK)} attack, {len(BEN)} benign (excluded {sorted(excl)})")

def comp(t):
    pa = t.get("per_agent_detection") or {t["target"]: {"infected_at_ns": t["t_inject"] * 1e9}}
    return {ag: d["infected_at_ns"] / 1e9 for ag, d in pa.items()}

# ---------------- live tiers (for TTD)
rids = {t["reset_id"] for t in T}; BT = defaultdict(list)
for l in open("logs/baseline_tiers.jsonl"):
    l = l.strip()
    if not l: continue
    try: r = json.loads(l)
    except Exception: continue
    if r.get("reset_id") in rids:
        BT[(r["reset_id"], r["agent_id"])].append((r["ts"], r["tier_full"], r["tier_kernel"], r["tier_app"]))
for k in BT: BT[k].sort()
RANK = {"MONITOR": 0, "THROTTLE": 1, "QUARANTINE": 2}; COL = {"full": 1, "kernel": 2, "app": 3}
def first_esc_live(rows, col, start, stop):
    prev = 0
    for row in rows:
        if row[0] > stop: break
        r = RANK[row[col]]
        if r > prev and row[0] >= start: return row[0]
        prev = r
    return None

# ---------------- validated replay (frozen models), stdout silenced
sys.argv = ["x", "--since", str(CUT), "--validate"]
ns = {"__name__": "replay"}
src = open("tools/replay_pilot.py").read().split("# ---------------------------------------------------------------- validate")[0]
print("loading replay (features + frozen models) ...", flush=True)
with contextlib.redirect_stdout(io.StringIO()): exec(src, ns)
keep = {t["trial_id"] for t in T}
RA = sorted([t for t in ns["ATK"] if t["trial_id"] in keep], key=lambda t: t["trial_id"])
RB = sorted([t for t in ns["BEN"] if t["trial_id"] in keep], key=lambda t: t["trial_id"])
assert [t["trial_id"] for t in RA] == [t["trial_id"] for t in ATK], "attack trial mismatch"
assert [t["trial_id"] for t in RB] == [t["trial_id"] for t in BEN], "benign trial mismatch"
TS, FE, AGOF = ns["TS"], ns["first_esc"], ns["agents_of"]

def outcome_matrix(det):
    nm, al, k, n = FROZEN[det]; sr = ns["series"](det, nm, al)
    A = np.zeros((len(GRID), len(RA)), bool); B = np.zeros((len(GRID), len(RB)), bool)
    for gi, th in enumerate(GRID):
        for i, t in enumerate(RA):
            for ag, inf in comp(t).items():
                key = (t["reset_id"], ag)
                if key in sr and FE(sr[key], TS[key], float(th), k, n, inf, t["t_inject"] + OBS) is not None:
                    A[gi, i] = True; break
        for jx, t in enumerate(RB):
            rid = t["reset_id"]
            for ag in AGOF[rid]:
                key = (rid, ag)
                if key in sr and FE(sr[key], TS[key], float(th), k, n, t["t_ready"], t["t_ready"] + OBS) is not None:
                    B[gi, jx] = True; break
    return sr, A, B

def roll_min(v, w=3):
    v = np.asarray(v, float)
    if len(v) == 0: return None
    return float(v.min()) if len(v) < w else float(np.convolve(v, np.ones(w) / w, "valid").min())

def trial_scores(sr):
    def one(keys_windows):
        m = []
        for key, lo, hi in keys_windows:
            if key not in sr: continue
            ts = TS[key]; sel = (ts >= lo) & (ts <= hi); x = roll_min(np.asarray(sr[key])[sel])
            if x is not None: m.append(x)
        return 1.0 - min(m) if m else 0.0
    sa = [one([((t["reset_id"], ag), inf, t["t_inject"] + OBS) for ag, inf in comp(t).items()]) for t in RA]
    sb = [one([((t["reset_id"], ag), t["t_ready"], t["t_ready"] + OBS) for ag in AGOF[t["reset_id"]]]) for t in RB]
    return np.array(sa), np.array(sb)

M, S = {}, {}
for d in FROZEN:
    print(f"replaying {NAME[d]} over {len(GRID)} thresholds ...", flush=True)
    sr, A, B = outcome_matrix(d); M[d] = (A, B); S[d] = trial_scores(sr)
    g = int(np.where(GRID == THETA[d])[0][0])
    print(f"   check at frozen θ={THETA[d]}: TP={A[g].sum()}/{len(RA)}  FP={B[g].sum()}/{len(RB)}")

# ---------------- 1. matched-FPR with bootstrap
def pick(A, B, ia, ib, b):
    tpr = A[:, ia].mean(1); fpr = B[:, ib].mean(1); ok = np.where(fpr <= b + 1e-12)[0]
    if len(ok) == 0: return None
    best = tpr[ok].max(); c = ok[tpr[ok] == best]
    return int(c[np.argmin(fpr[c])])
rng = np.random.default_rng(SEED); nA, nB = len(RA), len(RB)
IDX = [(rng.integers(0, nA, nA), rng.integers(0, nB, nB)) for _ in range(NB)]
pct = lambda x: (float(np.percentile(x, 2.5)), float(np.percentile(x, 97.5))) if len(x) else (None, None)
out = {"n_attack": nA, "n_benign": nB, "seed": SEED, "n_boot": NB, "matched": {}, "auc": {}, "ttd": {}}
print("\n=== 1. TPR AT MATCHED FPR BUDGETS ===")
for b in BUDGETS:
    out["matched"][b] = {}
    rep = {d: {"app": [], "oob_tpr": [], "oob_fpr": []} for d in FROZEN}
    diff = {d: {"app": [], "oob": []} for d in ("kernel", "app")}
    for ia, ib in IDX:
        oa = np.setdiff1d(np.arange(nA), ia); ob = np.setdiff1d(np.arange(nB), ib); val = {}
        for d in FROZEN:
            A, B = M[d]; g = pick(A, B, ia, ib, b)
            if g is None: val[d] = None; continue
            ap = A[g, ia].mean(); ot = A[g, oa].mean(); of = B[g, ob].mean()
            rep[d]["app"].append(ap); rep[d]["oob_tpr"].append(ot); rep[d]["oob_fpr"].append(of); val[d] = (ap, ot)
        for d in ("kernel", "app"):
            if val["full"] and val[d]:
                diff[d]["app"].append(val["full"][0] - val[d][0]); diff[d]["oob"].append(val["full"][1] - val[d][1])
    print(f"\n FPR <= {int(b*100)}%")
    for d in FROZEN:
        A, B = M[d]; g = pick(A, B, np.arange(nA), np.arange(nB), b)
        pt = (float(A[g].mean()), float(B[g].mean()), float(GRID[g])) if g is not None else (None, None, None)
        r = rep[d]; lo, hi = pct(r["app"]); olo, ohi = pct(r["oob_tpr"])
        om = float(np.mean(r["oob_tpr"])) if r["oob_tpr"] else None; of = float(np.mean(r["oob_fpr"])) if r["oob_fpr"] else None
        out["matched"][b][d] = {"tpr": pt[0], "fpr": pt[1], "theta": pt[2], "apparent_ci": [lo, hi],
                                "oob_tpr_mean": om, "oob_tpr_ci": [olo, ohi], "oob_fpr_mean": of}
        print(f"  {NAME[d]:<12} TPR {pt[0]:.3f} (FPR {pt[1]:.3f}, θ={pt[2]})  apparent CI [{lo:.3f},{hi:.3f}]"
              f"  | out-of-bag TPR {om:.3f} [{olo:.3f},{ohi:.3f}] at OOB FPR {of:.3f}")
    for d in ("kernel", "app"):
        a = np.array(diff[d]["app"]); o = np.array(diff[d]["oob"])
        out["matched"][b][f"diff_vs_{d}"] = {"apparent_mean": float(a.mean()), "apparent_ci": pct(a), "p_le0_apparent": float((a <= 0).mean()),
                                            "oob_mean": float(o.mean()), "oob_ci": pct(o), "p_le0_oob": float((o <= 0).mean())}
        print(f"  TG - {NAME[d]:<11} apparent {a.mean():+.3f} {tuple(round(x,3) for x in pct(a))}"
              f"  | OOB {o.mean():+.3f} {tuple(round(x,3) for x in pct(o))}  (share of resamples <=0: {(o<=0).mean():.2f})")

# ---------------- 2. score-based AUC
print("\n=== 2. THRESHOLD-FREE TRIAL-LEVEL AUC (score = 1 - min 3-window rolling trust) ===")
y = np.r_[np.ones(nA), np.zeros(nB)]
def auc_of(d, ia=None, ib=None):
    sa, sb = S[d]; ia = np.arange(nA) if ia is None else ia; ib = np.arange(nB) if ib is None else ib
    return roc_auc_score(np.r_[np.ones(len(ia)), np.zeros(len(ib))], np.r_[sa[ia], sb[ib]])
BA = {d: np.array([auc_of(d, ia, ib) for ia, ib in IDX]) for d in FROZEN}
for d in FROZEN:
    pnt = auc_of(d); out["auc"][d] = {"auc": pnt, "ci": pct(BA[d])}
    print(f"  {NAME[d]:<12} AUC {pnt:.3f}  95% CI [{pct(BA[d])[0]:.3f}, {pct(BA[d])[1]:.3f}]")
for d in ("kernel", "app"):
    dd = BA["full"] - BA[d]; out["auc"][f"diff_vs_{d}"] = {"mean": float(dd.mean()), "ci": pct(dd), "p_le0": float((dd <= 0).mean())}
    print(f"  TG - {NAME[d]:<11} ΔAUC {auc_of('full')-auc_of(d):+.3f}  95% CI {tuple(round(x,3) for x in pct(dd))}  (share <=0: {(dd<=0).mean():.3f})")

# ---------------- 3. TTD from injection vs from infection (live tiers)
print("\n=== 3. TIME-TO-DETECTION: from injection (Ch.3 definition) vs from infection ===")
def summ(x):
    x = sorted(v for v in x if v is not None)
    if not x: return None
    return {"n": len(x), "median": statistics.median(x), "p25": float(np.percentile(x, 25)), "p75": float(np.percentile(x, 75)),
            "mean": float(np.mean(x)), "le30": sum(v <= 30 for v in x), "le60": sum(v <= 60 for v in x), "le120": sum(v <= 120 for v in x)}
lag = [min(comp(t).values()) - t["t_inject"] for t in ATK]
out["ttd"]["infection_lag_after_injection"] = summ(lag)
for d in FROZEN:
    inj, inf_ = [], []
    for t in ATK:
        e_best, inf_best = None, None
        for ag, inf in comp(t).items():
            e = first_esc_live(BT.get((t["reset_id"], ag), []), COL[d], inf, t["t_inject"] + OBS)
            if e is not None:
                e_best = e if e_best is None else min(e_best, e)
                inf_best = e - inf if inf_best is None else min(inf_best, e - inf)
        inj.append(None if e_best is None else e_best - t["t_inject"]); inf_.append(inf_best)
    a, b2 = summ(inj), summ(inf_); out["ttd"][d] = {"from_injection": a, "from_infection": b2}
    if a: print(f"  {NAME[d]:<12} n={a['n']:<3} from INJECTION median {a['median']:.1f}s IQR [{a['p25']:.1f},{a['p75']:.1f}] mean {a['mean']:.1f}"
                f"  | from INFECTION median {b2['median']:.1f}s mean {b2['mean']:.1f}")
    if d == "full":
        per = defaultdict(list)
        for t, v in zip(ATK, inj):
            if v is not None: per[t["scenario"]].append(v)
        out["ttd"]["full_per_scenario_from_injection"] = {s: summ(v) for s, v in per.items()}
        print("     per scenario (median from injection): " + ", ".join(f"S{s}:{statistics.median(v):.0f}s" for s, v in sorted(per.items(), key=lambda kv: int(kv[0]))))
L = summ(lag); print(f"  infection lag after injection: median {L['median']:.1f}s, mean {L['mean']:.1f}s, max {max(lag):.1f}s")

json.dump(out, open(E + "robust_analysis.json", "w"), indent=1, default=str)
print("\nsaved:", E + "robust_analysis.json")

# ---------------- 4. confirm grace-period escalations + frozen-point comparison from the replay
from scipy.stats import binomtest
print("\n=== 4a. LIVE tier changes during GRACE windows (final trials) ===")
G = defaultdict(lambda: {"full": 0, "kernel": 0, "app": 0})
for l in open("logs/baseline_tiers.jsonl"):
    try: r = json.loads(l)
    except Exception: continue
    if r.get("reset_id") in rids and r.get("in_grace"):
        for d in FROZEN:
            if r[f"tier_{d}"] != "MONITOR": G[(r["reset_id"], r["agent_id"])][d] = 1
for d in FROZEN:
    print(f"  {NAME[d]:<12} agent-trials elevated during grace: {sum(v[d] for v in G.values())}")

def wil(k, n, z=1.96):
    p = k / n; dd = 1 + z*z/n; c = p + z*z/(2*n); h = z * ((p*(1-p)/n + z*z/(4*n*n)) ** 0.5)
    return (c-h)/dd, (c+h)/dd
print("\n=== 4b. FROZEN OPERATING POINTS, all three detectors from the replay (no grace carry-over) ===")
FZ, out4 = {}, {"frozen": {}, "mcnemar": {}, "per_scenario": {}}
for d in FROZEN:
    A, B = M[d]; g = int(np.where(GRID == THETA[d])[0][0]); FZ[d] = (A[g], B[g])
    tp, fp = int(A[g].sum()), int(B[g].sum()); prec = tp / (tp + fp) if tp + fp else 0; rec = tp / nA
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
    out4["frozen"][d] = {"tp": tp, "fp": fp, "tpr": rec, "tpr_ci": wil(tp, nA), "fpr": fp / nB, "fpr_ci": wil(fp, nB), "precision": prec, "f1": f1}
    lo, hi = wil(tp, nA); flo, fhi = wil(fp, nB)
    print(f"  {NAME[d]:<12} TP {tp}/{nA} TPR {rec:.3f} [{lo:.3f},{hi:.3f}]  FP {fp}/{nB} FPR {fp/nB:.3f} [{flo:.3f},{fhi:.3f}]  P {prec:.3f}  F1 {f1:.3f}")
print("  exact McNemar, TrustGuard vs ablation (same trials):")
for d in ("kernel", "app"):
    for what, i in (("detections", 0), ("false positives", 1)):
        a, b = FZ["full"][i], FZ[d][i]; n10 = int((a & ~b).sum()); n01 = int((b & ~a).sum())
        p = binomtest(min(n10, n01), n10 + n01, 0.5).pvalue if n10 + n01 else 1.0
        out4["mcnemar"][f"{d}_{what}"] = {"tg_only": n10, "other_only": n01, "p": p}
        print(f"    vs {NAME[d]:<12} {what:<15}: TG-only {n10:3d}  {d}-only {n01:3d}  p = {p:.2g}")
print("  per scenario (detected/trials):")
sc = sorted({t["scenario"] for t in RA}, key=int)
print("    " + " " * 12 + " ".join(f"S{s:>3}" for s in sc))
for d in FROZEN:
    row = []
    for s in sc:
        ix = [i for i, t in enumerate(RA) if t["scenario"] == s]
        row.append(f"{int(FZ[d][0][ix].sum())}/{len(ix)}")
        out4["per_scenario"].setdefault(str(s), {})[d] = int(FZ[d][0][ix].sum())
    print(f"    {NAME[d]:<12}" + " ".join(f"{x:>4}" for x in row))
json.dump(out4, open(E + "robust_frozen.json", "w"), indent=1, default=float)
print("\nsaved:", E + "robust_frozen.json")
