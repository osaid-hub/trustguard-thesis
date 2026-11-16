"""Round-2 FINAL analysis - implements ~/tg_evidence/prereg_final_round2.md exactly (read-only; writes result files)."""
import glob, json, os, re, statistics, subprocess, sys, io, contextlib
from collections import defaultdict, Counter
import numpy as np
from scipy.stats import binomtest
from sklearn.metrics import roc_auc_score
E = os.path.expanduser("~/tg_evidence/"); OBS = 300.0
CUT = float(open(E + "round2_final_cutoff.txt").read()); END = float(open(E + "round2_final_end.txt").read())
DET = {"full": ("TrustGuard", (2, 3), 0.80), "kernel": ("Kernel-only", (0, 0), 0.58), "app": ("App-only", (0, 0), 0.54)}
SEED, NB, ALPHA = 20261110, 2000, 0.0125
BUDGETS = [0.05, 0.10, 0.15, 0.20]; GRID = np.round(np.arange(0.20, 1.0001, 0.01), 2)
def wil(k, n, z=1.96):
    if n == 0: return [0.0, 0.0]
    p = k/n; d = 1 + z*z/n; c = p + z*z/(2*n); h = z*((p*(1-p)/n + z*z/(4*n*n))**0.5); return [(c-h)/d, (c+h)/d]
pct = lambda x: [float(np.percentile(x, 2.5)), float(np.percentile(x, 97.5))]
def summ(x):
    x = sorted(v for v in x if v is not None)
    if not x: return None
    return {"n": len(x), "median": float(statistics.median(x)), "p25": float(np.percentile(x, 25)), "p75": float(np.percentile(x, 75)),
            "mean": float(np.mean(x)), "sd": float(np.std(x, ddof=1)) if len(x) > 1 else 0.0, "min": float(x[0]), "max": float(x[-1]),
            "le30": sum(v <= 30 for v in x), "le60": sum(v <= 60 for v in x), "le120": sum(v <= 120 for v in x)}
OUT = {}

# ---------------- 1. trials + pre-registered exclusions
j = subprocess.run(["journalctl", "-o", "short-unix", "--no-pager", "_TRANSPORT=kernel", "--since", f"@{int(CUT)}"],
                   capture_output=True, text=True).stdout
LOCK = []
for l in j.splitlines():
    m = re.match(r"\s*([\d.]+) .*soft lockup.*stuck for (\d+)s", l)
    if m: e = float(m.group(1)); LOCK.append((e - int(m.group(2)), e))
boots = [b for b in subprocess.run(["journalctl", "--list-boots", "--no-pager"], capture_output=True, text=True).stdout.splitlines() if b.strip()]
ALL = []
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    try: t = json.load(open(f))
    except Exception: continue
    if not isinstance(t, dict) or "trial_id" not in t: continue
    s = int(str(t["trial_id"]).split("_")[-1])
    if CUT <= s <= END: t["_start"] = s; ALL.append(t)
inval = sorted(t["trial_id"] for t in ALL if not t.get("valid"))
V = [t for t in ALL if t.get("valid")]
endw = lambda t: (t.get("t_inject") or t.get("t_ready") or t["_start"]) + OBS
excl = sorted(t["trial_id"] for t in V if any(a <= endw(t) and b >= t["_start"] for a, b in LOCK))
T = sorted([t for t in V if t["trial_id"] not in set(excl)], key=lambda t: t["trial_id"])
_KS = os.environ.get("TG_KEEP_SEGMENTS")
if _KS:   # POST-HOC SENSITIVITY ONLY (not pre-registered): keep trials from the listed run segments
    from datetime import datetime as _dt
    _R = [_dt.fromisoformat(m.group(1).replace("Z", "+00:00")).timestamp() for m in (re.match(r"(\S+) resume", l) for l in open(E + "round2_final_interruptions.txt")) if m]
    _edges = [CUT] + _R + [END + 1]; _keep = {int(x) for x in _KS.split(",")}
    _seg = lambda s: max(i for i in range(len(_edges) - 1) if s >= _edges[i]) + 1
    T = [t for t in T if _seg(t["_start"]) in _keep]
    print(f"!! POST-HOC SENSITIVITY ANALYSIS: run segments {sorted(_keep)} only - NOT the pre-registered result")
ATK = [t for t in T if not t.get("benign")]; BEN = [t for t in T if t.get("benign")]
nA, nB = len(ATK), len(BEN)
print(f"=== 1. TRIALS ===\nsaved {len(ALL)} | invalid {len(inval)} {inval}\nsoft lockups since start: {len(LOCK)} {[int(b-a) for a, b in LOCK]} s "
      f"(journal boots listed: {len(boots)}) | lockup-excluded {len(excl)} {excl}")
print(f"ANALYSED: {nA} attack, {nB} benign | per scenario: " + ", ".join(f"S{s}:{c}" for s, c in sorted(Counter(t['scenario'] for t in ATK).items(), key=lambda kv: int(kv[0]))))
OUT["trials"] = {"saved": len(ALL), "invalid": inval, "excluded_lockup": excl, "lockups_s": [int(b-a) for a, b in LOCK],
                 "n_attack": nA, "n_benign": nB, "per_scenario_n": dict(Counter(str(t["scenario"]) for t in ATK)),
                 "interruptions": open(E + "round2_final_interruptions.txt").read().strip().splitlines() if os.path.exists(E + "round2_final_interruptions.txt") else []}

def comp(t):
    pa = t.get("per_agent_detection") or {t["target"]: {"infected_at_ns": t["t_inject"] * 1e9}}
    return {ag: d["infected_at_ns"] / 1e9 for ag, d in pa.items()}

# ---------------- 2. live outcomes
rids = {t["reset_id"] for t in T}; BT = defaultdict(list)
for l in open("logs/baseline_tiers.jsonl"):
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
def max_tier(rows, col, start, stop):
    return max([RANK[r[col]] for r in rows if start <= r[0] <= stop] or [0])
def judge_live(d):
    col = COL[d]; tp, ti, tf, tq, fp, fpi = [], [], [], [], [], []
    for t in ATK:
        eb = ib = None; mt = 0
        for ag, inf in comp(t).items():
            rows = BT.get((t["reset_id"], ag), []); e = first_esc(rows, col, inf, t["t_inject"] + OBS)
            mt = max(mt, max_tier(rows, col, inf, t["t_inject"] + OBS))
            if e is not None: eb = e if eb is None else min(eb, e); ib = (e - inf) if ib is None else min(ib, e - inf)
        tp.append(eb is not None); ti.append(None if eb is None else eb - t["t_inject"]); tf.append(ib); tq.append(mt)
    for t in BEN:
        hits = []; mt = 0
        for a in AG[t["reset_id"]]:
            rows = BT.get((t["reset_id"], a), []); e = first_esc(rows, col, t["t_ready"], t["t_ready"] + OBS)
            mt = max(mt, max_tier(rows, col, t["t_ready"], t["t_ready"] + OBS))
            if e is not None: hits.append((e, a))
        fp.append(bool(hits)); fpi.append({"onset_s": min(hits)[0] - t["t_ready"], "agents": sorted(a for _, a in hits), "max_tier": mt} if hits else None)
    return {"tp": np.array(tp), "fp": np.array(fp), "ttd_inj": ti, "ttd_inf": tf, "atk_max_tier": tq, "fp_info": fpi}
L = {d: judge_live(d) for d in DET}
AUD = {"tp": np.array([bool(t["detected"]) for t in ATK]), "fp": np.array([bool(t["false_positive"]) for t in BEN]),
       "ttd": [t.get("ttd_s") if t["detected"] else None for t in ATK]}
print(f"\ncross-check TrustGuard audit vs live tiers: attack {int((AUD['tp'] == L['full']['tp']).sum())}/{nA}, benign {int((AUD['fp'] == L['full']['fp']).sum())}/{nB}")
PRIM = {"full": (AUD["tp"], AUD["fp"]), "kernel": (L["kernel"]["tp"], L["kernel"]["fp"]), "app": (L["app"]["tp"], L["app"]["fp"])}
print("\n=== 2. PRIMARY RESULT (frozen operating points; TrustGuard = audit log, ablations = live tiers) ===")
OUT["primary"] = {}
for d, (nm, _, th) in DET.items():
    a, b = PRIM[d]; tp, fp = int(a.sum()), int(b.sum()); prec = tp/(tp+fp) if tp+fp else 0.0; rec = tp/nA
    f1 = 2*prec*rec/(prec+rec) if prec+rec else 0.0; tt = summ(L[d]["ttd_inj"])
    OUT["primary"][d] = {"theta": th, "tp": tp, "fn": nA-tp, "fp": fp, "tn": nB-fp, "tpr": rec, "tpr_ci": wil(tp, nA), "fpr": fp/nB,
                         "fpr_ci": wil(fp, nB), "precision": prec, "f1": f1, "ttd_from_injection": tt, "ttd_from_infection": summ(L[d]["ttd_inf"])}
    print(f"  {nm:<12} TP {tp:3d}/{nA} TPR {rec:.3f} [{wil(tp,nA)[0]:.3f},{wil(tp,nA)[1]:.3f}] | FP {fp:3d}/{nB} FPR {fp/nB:.3f} "
          f"[{wil(fp,nB)[0]:.3f},{wil(fp,nB)[1]:.3f}] | P {prec:.3f} F1 {f1:.3f} | TTD(inj) median {tt['median'] if tt else float('nan'):.1f}s")
print("  No defence   TP 0 | FP 0")
OUT["primary"]["full"]["ttd_audit"] = summ(AUD["ttd"])
print("\n  exact McNemar, TrustGuard vs ablation (same trials), Bonferroni alpha = 0.0125:")
OUT["mcnemar"] = {}
for d in ("kernel", "app"):
    for what, i in (("detections", 0), ("false_positives", 1)):
        a, b = PRIM["full"][i], PRIM[d][i]; n10 = int((a & ~b).sum()); n01 = int((b & ~a).sum())
        p = binomtest(min(n10, n01), n10 + n01, 0.5).pvalue if n10 + n01 else 1.0
        OUT["mcnemar"][f"{d}_{what}"] = {"tg_only": n10, "other_only": n01, "p": p, "significant": bool(p < ALPHA)}
        print(f"    vs {DET[d][0]:<12} {what:<16}: TG-only {n10:3d}  {d}-only {n01:3d}  p = {p:.2g}{'  *' if p < ALPHA else ''}")
tq = Counter(L["full"]["atk_max_tier"][i] for i in range(nA) if AUD["tp"][i])
fq = Counter(x["max_tier"] for x in L["full"]["fp_info"] if x)
print(f"\n  TrustGuard highest tier: detections THROTTLE {tq.get(1,0)} / QUARANTINE {tq.get(2,0)} | false positives THROTTLE {fq.get(1,0)} / QUARANTINE {fq.get(2,0)}")
OUT["tiers"] = {"detections": {"throttle": tq.get(1, 0), "quarantine": tq.get(2, 0)}, "false_positives": {"throttle": fq.get(1, 0), "quarantine": fq.get(2, 0)}}
print("\n  per scenario (detected / trials):")
sc = sorted({t["scenario"] for t in ATK}, key=int); OUT["per_scenario"] = {}
print("    " + " " * 12 + " ".join(f"{'S'+str(s):>6}" for s in sc))
for d in DET:
    row = []
    for s in sc:
        ix = [i for i, t in enumerate(ATK) if t["scenario"] == s]; k = int(PRIM[d][0][ix].sum())
        row.append(f"{k}/{len(ix)}"); OUT["per_scenario"].setdefault(str(s), {"n": len(ix)})[d] = k
    print(f"    {DET[d][0]:<12}" + " ".join(f"{x:>6}" for x in row))
fpi = [x for x in L["full"]["fp_info"] if x]
on = [x["onset_s"] for x in fpi]; agc = Counter(a for x in fpi for a in x["agents"])
also_k = sum(1 for i, x in enumerate(L["full"]["fp_info"]) if x and PRIM["kernel"][1][i]); also_a = sum(1 for i, x in enumerate(L["full"]["fp_info"]) if x and PRIM["app"][1][i])
both = sum(1 for i, x in enumerate(L["full"]["fp_info"]) if x and PRIM["kernel"][1][i] and PRIM["app"][1][i])
OUT["fp_characteristics"] = {"n": len(fpi), "onset_lt60": sum(o < 60 for o in on), "onset_60_180": sum(60 <= o < 180 for o in on),
                             "onset_ge180": sum(o >= 180 for o in on), "agents": dict(agc), "also_kernel": also_k, "also_app": also_a, "also_both": both,
                             "tg_only": len(fpi) - also_k - also_a + both}
print(f"\n  TrustGuard false positives: {OUT['fp_characteristics']}")

# ---------------- 3. replay (frozen models, window clock) for threshold sweeps
sys.argv = ["x", "--since", str(CUT), "--until", str(END + 1), "--validate"]; ns = {"__name__": "replay"}
src = open("tools/replay_pilot.py").read().split("# ---------------------------------------------------------------- validate")[0]
print("\nloading replay ...", flush=True)
with contextlib.redirect_stdout(io.StringIO()): exec(src, ns)
keep = {t["trial_id"] for t in T}
RA = sorted([t for t in ns["ATK"] if t["trial_id"] in keep], key=lambda t: t["trial_id"])
RB = sorted([t for t in ns["BEN"] if t["trial_id"] in keep], key=lambda t: t["trial_id"])
assert [t["trial_id"] for t in RA] == [t["trial_id"] for t in ATK] and [t["trial_id"] for t in RB] == [t["trial_id"] for t in BEN], "replay trial mismatch"
W, TS, CYC, AB, D, AGOF, mk = ns["W"], ns["TS"], ns["CYC"], ns["AB"], ns["D"], ns["agents_of"], ns["mk"]
WIN = float(ns["C"]["system"]["evaluation_window_seconds"]); PTS = {k: np.array(CYC[k], float) * WIN for k in W}
def series(d):
    out = {}
    for k in W:
        ak, aa = AB["kernel"]["minmax"][k], AB["app"]["minmax"][k]
        out[k] = 0.2*(1-ak) + 0.2*(1-aa) + 0.6*(1-D[k]) if d == "full" else (1-ak if d == "kernel" else 1-aa)
    return out
def fe(Tv, rts, pts, thi, k, n, start, end):
    p = mk(thi, k, n); prev = 0
    for Ti, ti, pi in zip(Tv, rts, pts):
        if ti > end: break
        tier, _ = p.update("x", float(Ti), float(pi)); r = RANK[tier]
        if r > prev and ti >= start: return ti
        prev = r
    return None
def matrix(sr, rule, grid):
    k, n = rule; MA = np.zeros((len(grid), nA), bool); MB = np.zeros((len(grid), nB), bool)
    for gi, th in enumerate(grid):
        for i, t in enumerate(RA):
            for ag, inf in comp(t).items():
                key = (t["reset_id"], ag)
                if key in sr and fe(sr[key], TS[key], PTS[key], float(th), k, n, inf, t["t_inject"] + OBS) is not None: MA[gi, i] = True; break
        for jx, t in enumerate(RB):
            for ag in AGOF[t["reset_id"]]:
                key = (t["reset_id"], ag)
                if key in sr and fe(sr[key], TS[key], PTS[key], float(th), k, n, t["t_ready"], t["t_ready"] + OBS) is not None: MB[gi, jx] = True; break
    return MA, MB
def trial_scores(sr):
    def one(items):
        m = []
        for key, lo, hi in items:
            if key not in sr: continue
            ts = TS[key]; v = np.asarray(sr[key])[(ts >= lo) & (ts <= hi)]
            if len(v): m.append(float(v.min()) if len(v) < 3 else float(np.convolve(v, np.ones(3)/3, "valid").min()))
        return 1 - min(m) if m else 0.0
    sa = np.array([one([((t["reset_id"], ag), inf, t["t_inject"] + OBS) for ag, inf in comp(t).items()]) for t in RA])
    sb = np.array([one([((t["reset_id"], ag), t["t_ready"], t["t_ready"] + OBS) for ag in AGOF[t["reset_id"]]]) for t in RB])
    return sa, sb
M, S = {}, {}
for d, (nm, rule, th) in DET.items():
    print(f"replaying {nm} over {len(GRID)} thresholds ...", flush=True)
    sr = series(d); M[d] = matrix(sr, rule, GRID); S[d] = trial_scores(sr)
    g = int(np.where(GRID == th)[0][0]); A, B = M[d]
    print(f"   replay at frozen θ={th}: TP {int(A[g].sum())} FP {int(B[g].sum())} | live TP {int(PRIM[d][0].sum())} FP {int(PRIM[d][1].sum())} | "
          f"trial agreement {int((A[g] == PRIM[d][0]).sum())}/{nA}, {int((B[g] == PRIM[d][1]).sum())}/{nB}")

# ---------------- 4. matched FPR with out-of-bag bootstrap
def pick(A, B, ia, ib, b):
    tpr = A[:, ia].mean(1); fpr = B[:, ib].mean(1); ok = np.where(fpr <= b + 1e-12)[0]
    if not len(ok): return None
    best = tpr[ok].max(); c = ok[tpr[ok] == best]; return int(c[np.argmin(fpr[c])])
rng = np.random.default_rng(SEED); IDX = [(rng.integers(0, nA, nA), rng.integers(0, nB, nB)) for _ in range(NB)]
print("\n=== 4. TPR AT MATCHED FPR (out-of-bag bootstrap, 2000 resamples, seed 20261110) ===")
OUT["matched"] = {}
for b in BUDGETS:
    rep = {d: [] for d in DET}; diff = {d: [] for d in ("kernel", "app")}; OUT["matched"][b] = {}
    for ia, ib in IDX:
        oa = np.setdiff1d(np.arange(nA), ia); ob = np.setdiff1d(np.arange(nB), ib); val = {}
        for d in DET:
            A, B = M[d]; g = pick(A, B, ia, ib, b)
            val[d] = (A[g, oa].mean(), B[g, ob].mean()) if g is not None else (0.0, 0.0); rep[d].append(val[d])
        for d in ("kernel", "app"): diff[d].append(val["full"][0] - val[d][0])
    print(f" FPR <= {int(b*100)}%")
    for d in DET:
        A, B = M[d]; g = pick(A, B, np.arange(nA), np.arange(nB), b); r = np.array(rep[d])
        OUT["matched"][b][d] = {"apparent_tpr": float(A[g].mean()) if g is not None else 0.0, "apparent_fpr": float(B[g].mean()) if g is not None else 0.0,
                                "oob_tpr": float(r[:, 0].mean()), "oob_tpr_ci": pct(r[:, 0]), "oob_fpr": float(r[:, 1].mean())}
        o = OUT["matched"][b][d]
        print(f"   {DET[d][0]:<12} apparent TPR {o['apparent_tpr']:.3f} | OOB TPR {o['oob_tpr']:.3f} [{o['oob_tpr_ci'][0]:.3f},{o['oob_tpr_ci'][1]:.3f}] at OOB FPR {o['oob_fpr']:.3f}")
    for d in ("kernel", "app"):
        x = np.array(diff[d]); OUT["matched"][b][f"diff_vs_{d}"] = {"mean": float(x.mean()), "ci": pct(x), "share_le0": float((x <= 0).mean())}
        print(f"   TG - {DET[d][0]:<12} {x.mean():+.3f}  95% CI [{pct(x)[0]:+.3f}, {pct(x)[1]:+.3f}]  (share <= 0: {(x <= 0).mean():.3f})")

# ---------------- 5. threshold-free AUC
print("\n=== 5. TRIAL-LEVEL AUC (score = 1 - min 3-window rolling trust), bootstrap 95% CI ===")
def auc_of(d, ia=None, ib=None):
    sa, sb = S[d]; ia = np.arange(nA) if ia is None else ia; ib = np.arange(nB) if ib is None else ib
    return roc_auc_score(np.r_[np.ones(len(ia)), np.zeros(len(ib))], np.r_[sa[ia], sb[ib]])
BA = {d: np.array([auc_of(d, ia, ib) for ia, ib in IDX]) for d in DET}; OUT["auc"] = {}
for d in DET:
    OUT["auc"][d] = {"auc": auc_of(d), "ci": pct(BA[d])}; print(f"   {DET[d][0]:<12} AUC {auc_of(d):.3f} [{pct(BA[d])[0]:.3f}, {pct(BA[d])[1]:.3f}]")
for d in ("kernel", "app"):
    x = BA["full"] - BA[d]; OUT["auc"][f"diff_vs_{d}"] = {"diff": auc_of("full") - auc_of(d), "ci": pct(x), "share_le0": float((x <= 0).mean())}
    print(f"   TG - {DET[d][0]:<12} ΔAUC {auc_of('full') - auc_of(d):+.3f}  95% CI [{pct(x)[0]:+.3f}, {pct(x)[1]:+.3f}]  (share <= 0: {(x <= 0).mean():.3f})")

# ---------------- 6. TTD
print("\n=== 6. TIME-TO-DETECTION (live tiers) ===")
for d in DET:
    a, b = summ(L[d]["ttd_inj"]), summ(L[d]["ttd_inf"])
    if a: print(f"   {DET[d][0]:<12} from INJECTION median {a['median']:.1f}s IQR [{a['p25']:.1f},{a['p75']:.1f}] mean {a['mean']:.1f} "
                f"(<=30s {a['le30']}, <=60s {a['le60']}) | from INFECTION median {b['median']:.1f}s")
per = defaultdict(list)
for t, v in zip(ATK, L["full"]["ttd_inj"]):
    if v is not None: per[str(t["scenario"])].append(v)
OUT["ttd_per_scenario_full"] = {s: summ(v) for s, v in per.items()}
print("   TrustGuard per scenario (median from injection): " + ", ".join(f"S{s}:{statistics.median(v):.0f}s" for s, v in sorted(per.items(), key=lambda kv: int(kv[0]))))

# ---------------- 7. pre-registered hypothesis decisions
print("\n=== 7. PRE-REGISTERED HYPOTHESIS DECISIONS ===")
OUT["hypotheses"] = {}
for h, d in (("H1", "kernel"), ("H2", "app")):
    mc = OUT["mcnemar"][f"{d}_detections"]; md = OUT["matched"][0.10][f"diff_vs_{d}"]
    a_ok = mc["significant"] and mc["tg_only"] > mc["other_only"]; b_ok = md["ci"][0] > 0
    v = "SUPPORTED" if a_ok and b_ok else ("PARTIALLY SUPPORTED" if a_ok or b_ok else "NOT SUPPORTED")
    OUT["hypotheses"][h] = {"vs": d, "mcnemar_ok": a_ok, "matched10_ok": b_ok, "verdict": v}
    print(f"   {h} (vs {DET[d][0]}): McNemar detections {'OK' if a_ok else 'not met'} (p={mc['p']:.2g}) | "
          f"matched FPR<=10% diff {md['mean']:+.3f} CI [{md['ci'][0]:+.3f},{md['ci'][1]:+.3f}] {'OK' if b_ok else 'not met'}  ->  {v}")
print("   H3: decided from the overhead re-measurement (separate step)")
OUT["roc"] = {d: [[float(M[d][1][g].mean()), float(M[d][0][g].mean()), float(GRID[g])] for g in range(len(GRID))] for d in DET}
OUT["scores"] = {d: {"atk": S[d][0].tolist(), "ben": S[d][1].tolist()} for d in DET}
OUT["ttd_lists"] = {d: [x for x in L[d]["ttd_inj"] if x is not None] for d in DET}
OUT["ttd_by_scenario"] = {str(t["scenario"]): [] for t in ATK}
for _t, _v in zip(ATK, L["full"]["ttd_inj"]):
    if _v is not None: OUT["ttd_by_scenario"][str(_t["scenario"])].append(_v)
_OF = E + ("round2_final_results.json" if not os.environ.get("TG_KEEP_SEGMENTS") else "round2_sensitivity_seg" + os.environ["TG_KEEP_SEGMENTS"].replace(",", "") + ".json")
json.dump(OUT, open(_OF, "w"), indent=1, default=float); print("saved:", _OF)
print("\nsaved:", E + "round2_final_results.json")
