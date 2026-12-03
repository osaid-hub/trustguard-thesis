"""CSV export of the exact data plotted by tools/journal_figures_vm.py -> figures/journal_ieee/data/.
No plotting. The loading lines are the same as journal_figures_vm.py (themselves verbatim from
tools/thesis_figures.py, line numbers noted). Refuses to overwrite. Floats written at full precision (repr).
Run from the repo root:  venv/bin/python3 tools/journal_figures_data.py
"""
import csv, hashlib, json, os, sys
import numpy as np
from sklearn.metrics import roc_curve

OUTD = "figures/journal_ieee/data"
DET = [("full", "TrustGuard"), ("kernel", "Kernel-only"), ("app", "Application-only")]
E = os.path.expanduser("~/tg_evidence/")                                   # thesis_figures.py l.24
used = {}
def load(name):                                                            # l.33-34
    p = E + name; used[name] = hashlib.sha256(open(p, "rb").read()).hexdigest(); return json.load(open(p))
R = load("repl_results.json"); P = R["primary"]                            # l.43
L = R["ttd_lists"]                                                         # l.97
G = load("round2_health_gate_retro.json")                                  # l.126
ROC = {}
for k, _ in DET:                                                           # l.83-84
    a, b = R["scores"][k]["atk"], R["scores"][k]["ben"]
    ROC[k] = roc_curve(np.r_[np.ones(len(a)), np.zeros(len(b))], np.r_[a, b])[:2]
TR = sorted(G["trials"], key=lambda t: t["start"])                         # chronological, as in Fig 26

files = ["roc_replication.csv", "operating_points.csv", "ttd_replication.csv", "health_gate_round2.csv"]
os.makedirs(OUTD, exist_ok=True)
for f in files:
    if os.path.exists(f"{OUTD}/{f}"): sys.exit(f"STOP: {OUTD}/{f} exists - not overwriting.")
def write(name, header, rows):
    with open(f"{OUTD}/{name}", "x", newline="") as fh:
        w = csv.writer(fh); w.writerow(header); w.writerows(rows)
    return len(rows)

counts = {}
counts["roc_replication.csv"] = write("roc_replication.csv", ["detector", "fpr", "tpr"],
    [(lab, repr(float(x)), repr(float(y))) for k, lab in DET for x, y in zip(*ROC[k])])
counts["operating_points.csv"] = write("operating_points.csv", ["detector", "fpr", "tpr", "auc"],
    [(lab, repr(P[k]["fpr"]), repr(P[k]["tpr"]), repr(R["auc"][k]["auc"])) for k, lab in DET])
counts["ttd_replication.csv"] = write("ttd_replication.csv", ["detector", "ttd_s"],
    [(lab, repr(float(v))) for k, lab in DET for v in L[k]])
counts["health_gate_round2.csv"] = write("health_gate_round2.csv", ["order", "trial_start", "segment", "median_f4", "held"],
    [(i, t["start"], t["segment"], repr(t["median_f4"]), int(bool(t["hold"]))) for i, t in enumerate(TR, 1)])

# ---- row counts
for f in files: print(f"{f:24s} {counts[f]} rows")
for f, col, keyname in (("roc_replication.csv", "detector", "ROC points"), ("ttd_replication.csv", "detector", "TTD"),
                        ("health_gate_round2.csv", "segment", "gate")):
    rows = list(csv.DictReader(open(f"{OUTD}/{f}"))); grp = {}
    for r in rows: grp[r[col]] = grp.get(r[col], 0) + 1
    extra = ""
    if col == "segment":
        extra = "  held " + ", ".join(f"seg {s}: {sum(int(r['held']) for r in rows if r['segment'] == s)}/{n}" for s, n in grp.items())
    print(f"{keyname:10s} per {col}: {grp}{extra}")
print("inputs sha256:", used)
for f in files: print(f"{OUTD}/{f}  {os.path.getsize(f'{OUTD}/{f}'):,} B")
