"""Development round 2 - follows ~/tg_evidence/prereg_dev_round2.md exactly.
SELECT = Phase 7 pilot; CHECK = former final run (used once, never to choose).
Fix F1: policy timestamps = cycle x window (sustained-for-H = 2 windows), all detectors."""
import io, os, re, sys, json, time, contextlib, csv
import numpy as np
from multiprocessing import Pool
from sklearn.metrics import roc_auc_score
E = os.path.expanduser("~/tg_evidence/")
rd = lambda f: float(open(E + f).read().strip())
P0, SHK, FIN = rd("phase7_pilot_cutoff.txt"), rd("phase7_shakedown_cutoff.txt"), rd("phase7_final_cutoff.txt")
EXCL = set(re.findall(r"smoke_\w+?_\d+", open(E + "phase7_final_excluded.txt").read()))
print(f"pilot from {P0:.0f}, shakedown from {SHK:.0f}, final from {FIN:.0f}; excluded {sorted(EXCL)}")
assert P0 < SHK < FIN

sys.argv = ["x", "--since", str(P0), "--validate"]; ns = {"__name__": "replay"}
src = open("tools/replay_pilot.py").read().split("# ---------------------------------------------------------------- validate")[0]
print("loading replay ...", flush=True)
with contextlib.redirect_stdout(io.StringIO()): exec(src, ns)
W, TS, CYC, AF, AB, D, AGOF, mk, comp, OBS = (ns[k] for k in ("W", "TS", "CYC", "AF", "AB", "D", "agents_of", "mk", "comp", "OBS"))
WIN = float(ns["C"]["system"]["evaluation_window_seconds"])
PTS = {k: np.array(CYC[k], float) * WIN for k in W}
tts = lambda t: int(str(t["trial_id"]).split("_")[-1])
part = lambda L, lo, hi: sorted([t for t in L if lo <= tts(t) < hi and t["trial_id"] not in EXCL], key=lambda t: t["trial_id"])
SA, SB = part(ns["ATK"], P0, SHK), part(ns["BEN"], P0, SHK)
_VC = rd("round2_verify_cutoff.txt") if os.path.exists(E + "round2_verify_cutoff.txt") else 1e18   # check set ends where verification begins
CA, CB = part(ns["ATK"], FIN, _VC), part(ns["BEN"], FIN, _VC)
print(f"SELECT {len(SA)} attack / {len(SB)} benign | CHECK {len(CA)} attack / {len(CB)} benign")
assert (len(SA), len(SB)) == (100, 80) and (len(CA), len(CB)) == (99, 99), "unexpected trial counts - stop and report"

RANK = {"MONITOR": 0, "THROTTLE": 1, "QUARANTINE": 2}
GRID = np.round(np.arange(0.40, 0.9601, 0.01), 2)          # 0.96 only for the theta+0.01 check
RULES = [(0, 0), (2, 3), (2, 4), (3, 4), (3, 5)]; NORMS = ["minmax", "quantile"]; ALPHAS = [0.3, 0.4, 0.5, 0.6, 0.7]
W3 = [(a/10, b/10, round(1 - (a + b)/10, 1)) for a in range(1, 9) for b in range(1, 9) if 1 <= 10 - a - b <= 8]
NPAR = {"C0": 1, "C1": 0, "C2": 2, "C3": 1, "C4": 0, "C5": 0}
DESC = {"C0": "current fusion", "C1": "layer-min", "C2": "layer-weighted", "C3": "kernel-anchored",
        "C4": "kernel-only ablation", "C5": "app-only ablation"}
CFG = []
for nm in NORMS:
    for r in RULES:
        CFG += [("C0", nm, r, (a,)) for a in ALPHAS] + [("C1", nm, r, ())] + [("C2", nm, r, w) for w in W3]
        CFG += [("C3", nm, r, (a,)) for a in ALPHAS] + [("C4", nm, r, ()), ("C5", nm, r, ())]

def series(c, nm, p):
    out = {}
    for k in W:
        af, ak, aa, d = AF[nm][k], AB["kernel"][nm][k], AB["app"][nm][k], D[k]
        if c == "C0":   T = p[0]*(1-af) + (1-p[0])*(1-d)
        elif c == "C1": T = np.minimum(np.minimum(1-ak, 1-aa), 1-d)
        elif c == "C2": T = p[0]*(1-ak) + p[1]*(1-aa) + p[2]*(1-d)
        elif c == "C3": T = np.minimum(1-ak, p[0]*(1-af) + (1-p[0])*(1-d))
        elif c == "C4": T = 1-ak
        else:           T = 1-aa
        out[k] = T
    return out

def fe(T, rts, pts, thi, k, n, start, end):
    p = mk(thi, k, n); prev = 0
    for Ti, ti, pi in zip(T, rts, pts):
        if ti > end: break
        tier, _ = p.update("x", float(Ti), float(pi)); r = RANK[tier]
        if r > prev and ti >= start: return ti
        prev = r
    return None

def outcomes(sr, rule, A, B, grid, pol="win"):
    k, n = rule; MA = np.zeros((len(grid), len(A)), bool); MB = np.zeros((len(grid), len(B)), bool)
    P = PTS if pol == "win" else TS
    for gi, th in enumerate(grid):
        for i, t in enumerate(A):
            for ag, inf in comp(t).items():
                key = (t["reset_id"], ag)
                if key in sr and fe(sr[key], TS[key], P[key], float(th), k, n, inf, t["t_inject"] + OBS) is not None:
                    MA[gi, i] = True; break
        for j, t in enumerate(B):
            rid = t["reset_id"]
            for ag in AGOF[rid]:
                key = (rid, ag)
                if key in sr and fe(sr[key], TS[key], P[key], float(th), k, n, t["t_ready"], t["t_ready"] + OBS) is not None:
                    MB[gi, j] = True; break
    return MA, MB

def score_auc(sr, A, B):
    def one(items):
        m = []
        for key, lo, hi in items:
            if key not in sr: continue
            ts = TS[key]; v = np.asarray(sr[key])[(ts >= lo) & (ts <= hi)]
            if len(v): m.append(v.min() if len(v) < 3 else np.convolve(v, np.ones(3)/3, "valid").min())
        return 1 - min(m) if m else 0.0
    sa = [one([((t["reset_id"], ag), inf, t["t_inject"] + OBS) for ag, inf in comp(t).items()]) for t in A]
    sb = [one([((t["reset_id"], ag), t["t_ready"], t["t_ready"] + OBS) for ag in AGOF[t["reset_id"]]]) for t in B]
    return float(roc_auc_score([1]*len(sa) + [0]*len(sb), sa + sb))

def robust_counts(tp, fp, na, nb, b=0.05):
    best = None
    for g in range(len(GRID) - 1):
        if fp[g]/nb <= b + 1e-12 and fp[g+1]/nb <= b + 1e-12:
            key = (tp[g]/na, -fp[g]/nb)
            if best is None or key > best[0]: best = (key, g)
    return None if best is None else best[1]

def robust_idx(MA, MB, ia, ib, b=0.05):
    tpr = MA[:, ia].mean(1); fpr = MB[:, ib].mean(1)
    ok = np.where((fpr[:-1] <= b + 1e-12) & (fpr[1:] <= b + 1e-12))[0]
    if not len(ok): return None
    best = tpr[ok].max(); c = ok[tpr[ok] == best]; return int(c[np.argmin(fpr[c])])

def work(i):
    c, nm, r, p = CFG[i]; MA, MB = outcomes(series(c, nm, p), r, SA, SB, GRID)
    return i, MA.sum(1).tolist(), MB.sum(1).tolist()

def wil(k, n, z=1.96):
    p = k/n; d = 1 + z*z/n; c = p + z*z/(2*n); h = z*((p*(1-p)/n + z*z/(4*n*n))**0.5); return [(c-h)/d, (c+h)/d]

if __name__ == "__main__":
    # ---- sanity: old frozen TrustGuard, REAL timestamps, must reproduce live
    old = series("C0", "quantile", (0.5,)); g91 = np.array([0.91])
    a, b = outcomes(old, (3, 5), SA, SB, g91, pol="real"); print(f"sanity SELECT (old frozen, real ts): TP {a.sum()}/100 FP {b.sum()}/80   [expect 74 / 6]")
    a, b = outcomes(old, (3, 5), CA, CB, g91, pol="real"); print(f"sanity CHECK  (old frozen, real ts): TP {a.sum()}/99 FP {b.sum()}/99   [expect 73 / 20]")
    a, b = outcomes(old, (3, 5), CA, CB, g91, pol="win");  print(f"effect of F1 alone on CHECK (old frozen, window ts): TP {a.sum()}/99 FP {b.sum()}/99", flush=True)

    # ---- grid on SELECT
    t0 = time.time(); RES = {}
    print(f"grid: {len(CFG)} configurations x {len(GRID)} thresholds on SELECT (4 processes) ...", flush=True)
    with Pool(4) as pool:
        for n_done, (i, tp, fp) in enumerate(pool.imap_unordered(work, range(len(CFG)), chunksize=2), 1):
            RES[i] = (tp, fp)
            if n_done % 50 == 0 or n_done == len(CFG):
                el = time.time() - t0; print(f"  {n_done}/{len(CFG)} done, {el/60:.1f} min elapsed, ~{el/n_done*(len(CFG)-n_done)/60:.0f} min left", flush=True)
    rows, WIN_ = [], {}
    for i, (c, nm, r, p) in enumerate(CFG):
        tp, fp = RES[i]; g = robust_counts(tp, fp, len(SA), len(SB))
        row = {"cand": c, "norm": nm, "rule": f"{r[0]}/{r[1]}" if r[0] else "sustained", "params": p,
               "theta": float(GRID[g]) if g is not None else None,
               "tpr": tp[g]/len(SA) if g is not None else 0.0, "fpr": fp[g]/len(SB) if g is not None else None}
        rows.append(row)
        if g is not None:
            k = (row["tpr"], -row["fpr"]); 
            if c not in WIN_ or k > WIN_[c][0]: WIN_[c] = (k, i, g)
    with open(E + "dev_round2_grid.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); [w.writerow(r) for r in rows]

    # ---- winners: OOB bootstrap on SELECT, then CHECK
    rng = np.random.default_rng(20261106); nA, nB = len(SA), len(SB)
    IDX = [(rng.integers(0, nA, nA), rng.integers(0, nB, nB)) for _ in range(2000)]
    OUT, OOB = {}, {}
    print("\n=== WINNER PER CANDIDATE (SELECT = pilot, robust rule at FPR <= 5%) ===")
    for c in ["C0", "C1", "C2", "C3", "C4", "C5"]:
        if c not in WIN_: print(f"  {c}: no feasible operating point"); continue
        _, i, g = WIN_[c]; cc, nm, r, p = CFG[i]; sr = series(cc, nm, p)
        MA, MB = outcomes(sr, r, SA, SB, GRID); ot = []
        for ia, ib in IDX:
            gg = robust_idx(MA, MB, ia, ib)
            oa = np.setdiff1d(np.arange(nA), ia); ob = np.setdiff1d(np.arange(nB), ib)
            ot.append((MA[gg, oa].mean(), MB[gg, ob].mean()) if gg is not None else (0.0, 0.0))
        OOB[c] = np.array(ot)
        XA, XB = outcomes(sr, r, CA, CB, GRID); tpc, fpc = int(XA[g].sum()), int(XB[g].sum())
        def matched(b):
            ok = np.where(XB.mean(1) <= b + 1e-12)[0]; return float(XA[ok].mean(1).max()) if len(ok) else 0.0
        OUT[c] = {"desc": DESC[c], "norm": nm, "rule": f"{r[0]}/{r[1]}" if r[0] else "sustained", "params": p, "theta": float(GRID[g]),
                  "select_tpr": int(MA[g].sum())/nA, "select_fpr": int(MB[g].sum())/nB,
                  "oob_tpr_mean": float(OOB[c][:, 0].mean()), "oob_tpr_ci": np.percentile(OOB[c][:, 0], [2.5, 97.5]).tolist(),
                  "oob_fpr_mean": float(OOB[c][:, 1].mean()),
                  "check_tp": tpc, "check_fp": fpc, "check_tpr": tpc/len(CA), "check_tpr_ci": wil(tpc, len(CA)),
                  "check_fpr": fpc/len(CB), "check_fpr_ci": wil(fpc, len(CB)),
                  "check_matched_tpr_5": matched(0.05), "check_matched_tpr_10": matched(0.10),
                  "check_score_auc": score_auc(sr, CA, CB)}
        o = OUT[c]
        print(f"  {c} {DESC[c]:<21} {nm:<8} {o['rule']:<9} p={p} θ={o['theta']:.2f} | SELECT TPR {o['select_tpr']:.3f} FPR {o['select_fpr']:.3f}"
              f" | OOB TPR {o['oob_tpr_mean']:.3f} [{o['oob_tpr_ci'][0]:.3f},{o['oob_tpr_ci'][1]:.3f}] OOB FPR {o['oob_fpr_mean']:.3f}")
    print("\n=== CHECK SET (former final run; used once, not for choosing) ===")
    for c, o in OUT.items():
        print(f"  {c} {o['desc']:<21} TPR {o['check_tpr']:.3f} [{o['check_tpr_ci'][0]:.3f},{o['check_tpr_ci'][1]:.3f}] ({o['check_tp']}/99)"
              f"  FPR {o['check_fpr']:.3f} [{o['check_fpr_ci'][0]:.3f},{o['check_fpr_ci'][1]:.3f}] ({o['check_fp']}/99)"
              f"  | TPR@FPR<=5% {o['check_matched_tpr_5']:.3f}  @<=10% {o['check_matched_tpr_10']:.3f}  | score AUC {o['check_score_auc']:.3f}")
    print("\n=== PRE-REGISTERED DECISION (OOB TPR gain over C0 >= 0.05 required) ===")
    dec = {}
    for c in ["C1", "C2", "C3"]:
        if c in OOB and "C0" in OOB:
            dd = OOB[c][:, 0] - OOB["C0"][:, 0]; dec[c] = (float(dd.mean()), np.percentile(dd, [2.5, 97.5]).tolist())
            print(f"  {c} - C0: OOB TPR gain {dd.mean():+.3f}  95% CI [{np.percentile(dd,2.5):+.3f}, {np.percentile(dd,97.5):+.3f}]")
    elig = [c for c in dec if dec[c][0] >= 0.05]
    choice = max(elig, key=lambda c: (dec[c][0], -NPAR[c])) if elig else "C0"
    print(f"  -> DECISION: {choice} ({DESC[choice]}) + fix F1" + ("" if elig else "  (no candidate cleared +0.05; keep current fusion)"))
    json.dump({"winners": OUT, "decision": choice, "gains": dec}, open(E + "dev_round2_results.json", "w"), indent=1, default=str)
    print("saved:", E + "dev_round2_results.json", "and", E + "dev_round2_grid.csv")
