"""Task 10 part B: collect thesis numbers from the existing results files into ONE new file,
~/tg_evidence/thesis_facts_results.json (refuses to overwrite). Read-only otherwise.

  B5 TTD per detector and run: n, min, p10, median, p90, max  (COMPUTED here from results `ttd_lists`,
     = TTD from injection on the live tiers; plus TrustGuard's audit-log TTD from the trial files)
  B6 AUC + 95% CI per detector, dAUC vs kernel-only / app-only + CI  (COPIED from results `auc`)
  B7 per-scenario detected/total, 497 run and segments 1+3           (COPIED from `per_scenario`)
  B9 false-positive McNemar, 497 run and segments 1+3                (COPIED from `mcnemar`)
Percentiles: numpy default (linear), as everywhere else in the project.
Run from the repo root:  venv/bin/python3 tools/thesis_facts.py
"""
import glob, hashlib, json, os, sys, time
import numpy as np

E = os.path.expanduser("~/tg_evidence/")
OUT = E + "thesis_facts_results.json"
if os.path.exists(OUT):
    sys.exit(f"STOP: {OUT} exists - not overwriting.")
SRC = {"round2_497": "round2_final_results.json", "replication": "repl_results.json",
       "round2_seg13_posthoc": "round2_sensitivity_seg13.json"}
CUT = {"round2_497": ("round2_final_cutoff.txt", "round2_final_end.txt"), "replication": ("repl_cutoff.txt", "repl_end.txt")}
R = {k: json.load(open(E + f)) for k, f in SRC.items()}
DET = {"full": "TrustGuard", "kernel": "kernel-only", "app": "app-only"}


def summ(v):
    v = np.asarray([x for x in v if x is not None], float)
    if not len(v): return {"n": 0}
    p = np.percentile(v, [10, 50, 90])
    return {"n": int(len(v)), "min": float(v.min()), "p10": float(p[0]), "median": float(p[1]), "p90": float(p[2]), "max": float(v.max())}


def audit_ttd(run):
    """TrustGuard TTD from the audit log (trial files' ttd_s) for analysed, detected attack trials."""
    c, e = (float(open(E + f).read()) for f in CUT[run]); ex = set(R[run]["trials"]["excluded_lockup"]); v = []
    for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
        try: t = json.load(open(f))
        except Exception: continue
        if not isinstance(t, dict) or "trial_id" not in t: continue
        s = int(str(t["trial_id"]).split("_")[-1])
        if c <= s <= e and t.get("valid") and t["trial_id"] not in ex and not t.get("benign") and t.get("detected"):
            v.append(t.get("ttd_s"))
    return v


out = {"script": "tools/thesis_facts.py", "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
       "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
       "sources": {k: {"file": "~/tg_evidence/" + f, "sha256": hashlib.sha256(open(E + f, "rb").read()).hexdigest()} for k, f in SRC.items()}}
out["B5_ttd_from_injection_live_tiers_COMPUTED"] = {run: {DET[d]: summ(R[run]["ttd_lists"][d]) for d in DET} for run in SRC}
out["B5_trustguard_ttd_audit_log_COMPUTED"] = {run: summ(audit_ttd(run)) for run in CUT}
for run in CUT:   # consistency with the results files' own summaries
    for d in DET:
        a, b = out["B5_ttd_from_injection_live_tiers_COMPUTED"][run][DET[d]], R[run]["primary"][d]["ttd_from_injection"]
        assert a["n"] == b["n"] and abs(a["median"] - b["median"]) < 1e-9 and abs(a["min"] - b["min"]) < 1e-9, (run, d)
    assert out["B5_trustguard_ttd_audit_log_COMPUTED"][run]["n"] == R[run]["primary"]["full"]["ttd_audit"]["n"], run
out["B6_auc_COPIED"] = {run: R[run]["auc"] for run in SRC}
out["B7_per_scenario_COPIED"] = {run: R[run]["per_scenario"] for run in ("round2_497", "round2_seg13_posthoc")}
out["B9_mcnemar_false_positives_COPIED"] = {run: {"vs_kernel": R[run]["mcnemar"]["kernel_false_positives"], "vs_app": R[run]["mcnemar"]["app_false_positives"]}
                                            for run in ("round2_497", "round2_seg13_posthoc", "replication")}
with open(OUT, "x") as f:
    json.dump(out, f, indent=1)

f2 = lambda x: f"{x:.1f}"
print("B5 TTD from injection (live tiers):")
for run in SRC:
    for d, s in out["B5_ttd_from_injection_live_tiers_COMPUTED"][run].items():
        print(f"  {run:22s} {d:12s} n {s['n']:3d} | min {f2(s['min'])} p10 {f2(s['p10'])} median {f2(s['median'])} p90 {f2(s['p90'])} max {f2(s['max'])}")
for run, s in out["B5_trustguard_ttd_audit_log_COMPUTED"].items():
    print(f"  {run:22s} TG (audit)   n {s['n']:3d} | min {f2(s['min'])} p10 {f2(s['p10'])} median {f2(s['median'])} p90 {f2(s['p90'])} max {f2(s['max'])}")
print("B6 AUC [95% CI]:")
for run, a in out["B6_auc_COPIED"].items():
    print(f"  {run:22s} " + " | ".join(f"{DET[d]} {a[d]['auc']:.3f} [{a[d]['ci'][0]:.3f}, {a[d]['ci'][1]:.3f}]" for d in DET)
          + f" | dAUC vs kernel {a['diff_vs_kernel']['diff']:+.3f} [{a['diff_vs_kernel']['ci'][0]:+.3f}, {a['diff_vs_kernel']['ci'][1]:+.3f}]"
          + f" | vs app {a['diff_vs_app']['diff']:+.3f} [{a['diff_vs_app']['ci'][0]:+.3f}, {a['diff_vs_app']['ci'][1]:+.3f}]")
print("B7 per scenario (TG / kernel / app of n):")
for run, ps in out["B7_per_scenario_COPIED"].items():
    print(f"  {run:22s} " + "  ".join(f"S{s}: {ps[s]['full']}/{ps[s]['kernel']}/{ps[s]['app']} of {ps[s]['n']}" for s in sorted(ps, key=int)))
print("B9 false-positive McNemar (TG-only vs other-only, p):")
for run, m in out["B9_mcnemar_false_positives_COPIED"].items():
    print(f"  {run:22s} vs kernel {m['vs_kernel']['tg_only']} vs {m['vs_kernel']['other_only']} p={m['vs_kernel']['p']:.4g} | vs app {m['vs_app']['tg_only']} vs {m['vs_app']['other_only']} p={m['vs_app']['p']:.4g}")
print("written:", OUT)
