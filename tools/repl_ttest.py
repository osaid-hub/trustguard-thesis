"""Secondary analysis: per-scenario paired t-tests (Ch1 plan), TrustGuard vs each ablation.

Method (same as the 497-trial run figures t(9)=2.57 / 3.43):
  per scenario s: TPR_s = detections_s / n_s   (from <results>.json "per_scenario")
  paired t-test across the 10 scenarios (scipy.stats.ttest_rel, two-sided), df = 9
  Cohen's d_z = mean(d) / sd(d, ddof=1), d = TPR_TG - TPR_ablation

Step 1 recomputes the 497-trial run from round2_final_results.json and STOPS if it does
not reproduce the reported t(9) = 2.57 (kernel-only) and 3.43 (app-only) at 2 dp.
Step 2 computes the replication from repl_results.json and writes a NEW file
~/tg_evidence/repl_ttest.json (refuses to overwrite). Read-only on everything else.

Run from the repo root:  venv/bin/python3 tools/repl_ttest.py
"""
import hashlib, json, os, sys, time
import numpy as np
from scipy import stats

E = os.path.expanduser("~/tg_evidence/")
OUT = E + "repl_ttest.json"
REPORTED_497 = {"kernel": 2.57, "app": 3.43}   # reproduction check only, never written as a result


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def ttests(results_file):
    """Per-scenario paired t-tests from one results JSON."""
    ps = json.load(open(E + results_file))["per_scenario"]
    sc = sorted(ps, key=int)
    tpr = {k: np.array([ps[s][k] / ps[s]["n"] for s in sc]) for k in ("full", "kernel", "app")}
    out = {"scenarios": sc,
           "n_per_scenario": [ps[s]["n"] for s in sc],
           "tpr_per_scenario": {k: [round(float(v), 6) for v in tpr[k]] for k in tpr}}
    for abl in ("kernel", "app"):
        d = tpr["full"] - tpr[abl]
        t, p = stats.ttest_rel(tpr["full"], tpr[abl])
        out["vs_" + abl] = {"t": float(t), "df": len(sc) - 1, "p_two_sided": float(p),
                            "cohens_dz": float(d.mean() / d.std(ddof=1)),
                            "mean_diff": float(d.mean()), "sd_diff": float(d.std(ddof=1))}
    return out


# ---- Step 1: method check on the 497-trial run
r2 = ttests("round2_final_results.json")
print("497-trial run (round2_final_results.json):")
ok = True
for abl in ("kernel", "app"):
    r = r2["vs_" + abl]
    print(f"  vs {abl:6s}: t({r['df']}) = {r['t']:.2f}  p = {r['p_two_sided']:.4f}  d_z = {r['cohens_dz']:.2f}")
    ok &= round(r["t"], 2) == REPORTED_497[abl]
if not ok:
    sys.exit("STOP: method does not reproduce the reported 2.57 / 3.43 - nothing written.")
print("  method check: reproduces 2.57 / 3.43  OK")

# ---- Step 2: replication
rp = ttests("repl_results.json")
print("Replication (repl_results.json):")
for abl in ("kernel", "app"):
    r = rp["vs_" + abl]
    print(f"  vs {abl:6s}: t({r['df']}) = {r['t']:.2f}  p = {r['p_two_sided']:.4f}  d_z = {r['cohens_dz']:.2f}")

if os.path.exists(OUT):
    sys.exit(f"STOP: {OUT} already exists - not overwriting.")
doc = {"analysis": "secondary per-scenario paired t-tests (Ch1 plan); confirmatory test is exact McNemar",
       "method": "TPR_s = detections/n per scenario; scipy.stats.ttest_rel two-sided; d_z = mean(d)/sd(d, ddof=1)",
       "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
       "script": "tools/repl_ttest.py", "script_sha256": sha256(__file__),
       "sources": {"repl_results.json": sha256(E + "repl_results.json"),
                   "round2_final_results.json": sha256(E + "round2_final_results.json")},
       "replication": rp,
       "method_check_497": r2}
with open(OUT, "x") as f:   # "x" = fail if the file appeared meanwhile
    json.dump(doc, f, indent=1)
print("written:", OUT)
