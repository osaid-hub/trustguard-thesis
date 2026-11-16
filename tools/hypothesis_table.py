"""Task 11: H1/H2 verdict table per run and comparison, from the results files only.
Writes ONE new file ~/tg_evidence/hypothesis_verdicts.json (refuses to overwrite).

Pre-registered rule (prereg_final_round2.md; implemented in tools/round2_final_analysis.py l.258-263):
  condition (a) McNemar on detections significant at Bonferroni alpha (p < 0.0125) AND tg_only > other_only
  condition (b) TrustGuard - ablation out-of-bag TPR difference at matched FPR <= 10% has 95% CI lower bound > 0
  SUPPORTED if (a) and (b); PARTIALLY SUPPORTED if exactly one; NOT SUPPORTED if neither.
H1 = vs kernel-only (AgentSight-like stand-in), H2 = vs app-only. Segments 1+3 is a post-hoc sensitivity
analysis (not pre-registered). Every verdict is asserted equal to the file's own `hypotheses` entry.
Run from the repo root:  venv/bin/python3 tools/hypothesis_table.py
"""
import hashlib, json, os, sys, time
E = os.path.expanduser("~/tg_evidence/"); OUT = E + "hypothesis_verdicts.json"
if os.path.exists(OUT): sys.exit(f"STOP: {OUT} exists - not overwriting.")
ALPHA = 0.0125
RUNS = [("replication (pre-registered, headline)", "repl_results.json"),
        ("497-trial run (pre-registered)", "round2_final_results.json"),
        ("segments 1+3 (post-hoc sensitivity)", "round2_sensitivity_seg13.json")]
rows, src = [], {}
for run, f in RUNS:
    R = json.load(open(E + f)); src[f] = hashlib.sha256(open(E + f, "rb").read()).hexdigest()
    for h, d, lab in (("H1", "kernel", "kernel-only"), ("H2", "app", "app-only")):
        mc = R["mcnemar"][f"{d}_detections"]; md = R["matched"]["0.1"][f"diff_vs_{d}"]
        a = bool(mc["p"] < ALPHA and mc["tg_only"] > mc["other_only"]); b = bool(md["ci"][0] > 0)
        v = "SUPPORTED" if a and b else ("PARTIALLY SUPPORTED" if a or b else "NOT SUPPORTED")
        assert v == R["hypotheses"][h]["verdict"] and a == R["hypotheses"][h]["mcnemar_ok"] and b == R["hypotheses"][h]["matched10_ok"], (f, h)
        rows.append({"run": run, "file": f, "hypothesis": h, "vs": lab,
                     "mcnemar_tg_only": mc["tg_only"], "mcnemar_other_only": mc["other_only"], "mcnemar_p": mc["p"],
                     "cond_a_mcnemar": a, "matched10_diff": md["mean"], "matched10_ci": md["ci"], "cond_b_matched10": b, "verdict": v})
doc = {"rule": __doc__.split("Pre-registered rule")[1].split("Run from")[0].strip(), "alpha": ALPHA,
       "script": "tools/hypothesis_table.py", "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
       "sources_sha256": src, "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "rows": rows}
with open(OUT, "x") as fh: json.dump(doc, fh, indent=1)
for r in rows:
    print(f"{r['run']:40s} {r['hypothesis']} vs {r['vs']:11s} | McNemar {r['mcnemar_tg_only']} vs {r['mcnemar_other_only']} p={r['mcnemar_p']:.2g} "
          f"(a) {'met' if r['cond_a_mcnemar'] else 'NOT met'} | dTPR@FPR<=10% {r['matched10_diff']:+.3f} [{r['matched10_ci'][0]:+.3f}, {r['matched10_ci'][1]:+.3f}] "
          f"(b) {'met' if r['cond_b_matched10'] else 'NOT met'} | {r['verdict']}")
print("written:", OUT)
