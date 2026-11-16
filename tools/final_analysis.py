"""Phase 7 FINAL analysis on the frozen system (tag phase7-frozen).
Primary = live audit outcomes. Ablations = live baseline_tiers.jsonl, same judging window.
Exclusions (fixed before analysis): invalid trials; trials overlapping a kernel soft lockup."""
import glob, json, os, re, statistics, subprocess, sys
from collections import defaultdict
import numpy as np
from scipy.stats import binomtest
E = os.path.expanduser("~/tg_evidence/"); OBS = 300.0
CUT = float(open(E + "phase7_final_cutoff.txt").read())
FROZEN = {"full": ("quantile", 0.5, 3, 5), "kernel": ("minmax", 0.0, 0, 0), "app": ("minmax", 0.0, 2, 4)}
THETA = {"full": 0.91, "kernel": 0.62, "app": 0.55}

def wilson(k, n, z=1.96):
    if n == 0: return (0.0, 0.0)
    p = k / n; d = 1 + z*z/n; c = p + z*z/(2*n); h = z * ((p*(1-p)/n + z*z/(4*n*n)) ** 0.5)
    return ((c-h)/d, (c+h)/d)
def fmt(k, n): lo, hi = wilson(k, n); return f"{k/n:.3f} [{lo:.3f}, {hi:.3f}] ({k}/{n})"

# ---- soft lockups across all boots since cutoff
j = subprocess.run(["journalctl", "-o", "short-unix", "--no-pager", "_TRANSPORT=kernel", "--since", f"@{int(CUT)}"],
                   capture_output=True, text=True).stdout
LOCK = []
for l in j.splitlines():
    m = re.match(r"\s*([\d.]+) .*soft lockup.*stuck for (\d+)s", l)
    if m: e = float(m.group(1)); LOCK.append((e - int(m.group(2)), e))

# ---- trials
ALL = []
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    try: t = json.load(open(f))
    except Exception: continue
    if not isinstance(t, dict) or "trial_id" not in t: continue
    s = int(str(t["trial_id"]).split("_")[-1])
    if s >= CUT: t["_start"] = s; ALL.append(t)
inval = [t["trial_id"] for t in ALL if not t.get("valid")]
V = [t for t in ALL if t.get("valid")]
end = lambda t: (t.get("t_inject") or t.get("t_ready") or t["_start"]) + OBS
excl = [t["trial_id"] for t in V if any(a <= end(t) and b >= t["_start"] for a, b in LOCK)]
T = [t for t in V if t["trial_id"] not in set(excl)]
ATK = [t for t in T if not t.get("benign")]; BEN = [t for t in T if t.get("benign")]
print(f"final trials saved: {len(ALL)} | invalid: {len(inval)} | lockup-excluded: {len(excl)} {excl}")
print(f"soft lockups during final: {[(int(b-a)) for a, b in LOCK]} s")
print(f"ANALYSED: {len(ATK)} attack, {len(BEN)} benign\n")

def comp(t):
    pa = t.get("per_agent_detection") or {t["target"]: {"infected_at_ns": t["t_inject"] * 1e9}}
    return {ag: d["infected_at_ns"] / 1e9 for ag, d in pa.items()}

# ---- live tiers (all three detectors) from baseline_tiers.jsonl
rids = {t["reset_id"] for t in T}; BT = defaultdict(list)
for l in open("logs/baseline_tiers.jsonl"):
    l = l.strip()
    if not l: continue
    try: r = json.loads(l)
    except Exception: continue
    if r.get("reset_id") in rids:
        BT[(r["reset_id"], r["agent_id"])].append((r["ts"], r["tier_full"], r["tier_kernel"], r["tier_app"]))
for k in BT: BT[k].sort()
AG = defaultdict(set)
for (rid, ag) in BT: AG[rid].add(ag)
RANK = {"MONITOR": 0, "THROTTLE": 1, "QUARANTINE": 2}; COL = {"full": 1, "kernel": 2, "app": 3}
def first_esc(rows, col, start, stop):
    prev = 0
    for row in rows:
        if row[0] > stop: break
        r = RANK[row[col]]
        if r > prev and row[0] >= start: return row[0]
        prev = r
    return None
def judge_live(det):
    tp, ttd, fp = [], [], []
    for t in ATK:
        hit = None
        for ag, inf in comp(t).items():
            e = first_esc(BT.get((t["reset_id"], ag), []), COL[det], inf, t["t_inject"] + OBS)
            if e is not None: hit = e - inf if hit is None else min(hit, e - inf)
        tp.append(hit is not None); ttd.append(hit)
    for t in BEN:
        fp.append(any(first_esc(BT[(t["reset_id"], a)], COL[det], t["t_ready"], t["t_ready"] + OBS) is not None
                      for a in AG[t["reset_id"]]))
    return tp, ttd, fp

R = {}
R["full_audit"] = ([bool(t["detected"]) for t in ATK], [t.get("ttd_s") if t["detected"] else None for t in ATK],
                   [bool(t["false_positive"]) for t in BEN])
for d in ("full", "kernel", "app"): R[d] = judge_live(d)
agree_tp = sum(a == b for a, b in zip(R["full_audit"][0], R["full"][0]))
agree_fp = sum(a == b for a, b in zip(R["full_audit"][2], R["full"][2]))
print(f"cross-check TrustGuard audit vs live tiers: attack {agree_tp}/{len(ATK)}, benign {agree_fp}/{len(BEN)}\n")

def ttd_s(v):
    x = sorted(a for a in v if a is not None)
    return f"median {statistics.median(x):.1f}s IQR [{np.percentile(x,25):.1f}, {np.percentile(x,75):.1f}]" if x else "-"
print("=== MAIN RESULT (frozen operating points) ===")
for lab, key in (("TrustGuard (audit, PRIMARY)", "full_audit"), ("Kernel-only ablation", "kernel"), ("App-only ablation", "app")):
    tp, ttd, fp = R[key]
    print(f"{lab:<28} TPR={fmt(sum(tp), len(tp))}  FPR={fmt(sum(fp), len(fp))}  TTD {ttd_s(ttd)}")
print(f"{'No defence':<28} TPR=0.000  FPR=0.000\n")

print("=== PAIRED McNEMAR (exact), TrustGuard audit vs ablation, same trials ===")
for d in ("kernel", "app"):
    for what, i in (("detections", 0), ("false positives", 2)):
        a, b = R["full_audit"][i], R[d][i]
        n10 = sum(x and not y for x, y in zip(a, b)); n01 = sum(y and not x for x, y in zip(a, b))
        p = binomtest(min(n10, n01), n10 + n01, 0.5).pvalue if n10 + n01 else 1.0
        print(f"  vs {d:<6} {what:<15}: TrustGuard-only={n10}  {d}-only={n01}  p={p:.2g}")

print("\n=== PER SCENARIO (detected / trials) ===")
sc = sorted({t["scenario"] for t in ATK}, key=int)
print("scenario     " + " ".join(f"{s:>5}" for s in sc))
for lab, key in (("TrustGuard", "full_audit"), ("kernel-only", "kernel"), ("app-only", "app")):
    row = [f"{sum(d for d, t in zip(R[key][0], ATK) if t['scenario'] == s)}/{sum(1 for t in ATK if t['scenario'] == s)}" for s in sc]
    print(f"{lab:<12} " + " ".join(f"{x:>5}" for x in row))

# ---- AUC via validated replay: theta sweep, all else frozen
sys.argv = ["x", "--since", str(CUT), "--validate"]
ns = {"__name__": "replay"}
exec(open("tools/replay_pilot.py").read().split("# ---------------------------------------------------------------- validate")[0], ns)
keep = {t["trial_id"] for t in T}
ns["ATK"] = [t for t in ns["ATK"] if t["trial_id"] in keep]; ns["BEN"] = [t for t in ns["BEN"] if t["trial_id"] in keep]
print(f"\n=== ROC / AUC (replay, θ sweep, other settings frozen; {len(ns['ATK'])} attack / {len(ns['BEN'])} benign) ===")
out = {"n_attack": len(ATK), "n_benign": len(BEN), "excluded": excl, "invalid": inval}
for d, (nm, al, k, n) in FROZEN.items():
    sr = ns["series"](d, nm, al); pts = [(0.0, 0.0), (1.0, 1.0)]
    for th in np.round(np.arange(0.20, 1.0001, 0.01), 2):
        tp, fp, _, _ = ns["evaluate"](sr, float(th), k, n)
        pts.append((fp / len(ns["BEN"]), tp / len(ns["ATK"])))
    pts = sorted(set(pts)); xs, ys = zip(*pts)
    auc = float(np.trapz(ys, xs))
    tp, fp, _, _ = ns["evaluate"](sr, THETA[d], k, n)
    print(f"  {d:<6} AUC={auc:.3f} | replay at frozen θ={THETA[d]}: TPR={tp/len(ns['ATK']):.3f} FPR={fp/len(ns['BEN']):.3f}")
    out[f"auc_{d}"] = auc
for key in ("full_audit", "kernel", "app"):
    tp, ttd, fp = R[key]
    out[key] = {"tp": sum(tp), "n_atk": len(tp), "fp": sum(fp), "n_ben": len(fp),
                "ttd_median": statistics.median([x for x in ttd if x is not None]) if any(x is not None for x in ttd) else None}
json.dump(out, open(E + "phase7_final_results.json", "w"), indent=1, default=str)
print("\nsaved:", E + "phase7_final_results.json")
