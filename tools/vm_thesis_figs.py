"""Thesis-style Figures 24, 25, 27 (same style as Figures 19-29).
Run on the VM:  python3 vm_thesis_figs.py ~/trustguard/figures/journal_ieee/data ~/trustguard/figures/thesis_ch4
Reads the CSVs exported earlier; draws only, never changes data. Stops if any check fails."""
import sys, csv, os
from collections import defaultdict
import numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FixedLocator, FixedFormatter, NullLocator

D, OUT = sys.argv[1], sys.argv[2]; os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({
    "font.family": ["Liberation Sans", "Arial", "DejaVu Sans"], "font.size": 11, "axes.titlesize": 12, "axes.titleweight": "bold",
    "axes.labelsize": 11.5, "xtick.labelsize": 10.5, "ytick.labelsize": 10.5, "legend.fontsize": 10.5,
    "axes.edgecolor": "#444444", "axes.grid": True, "grid.color": "#dddddd", "grid.linewidth": 0.8, "axes.axisbelow": True,
    "axes.spines.top": False, "axes.spines.right": False, "mathtext.fontset": "dejavusans"})
TG, KO, AO, RED = "#00357A", "#2E7D32", "#E67E22", "#C62828"
COL = {"TrustGuard": TG, "Kernel-only": KO, "Application-only": AO}
STY = {"TrustGuard": ("-", "o"), "Kernel-only": ("--", "s"), "Application-only": ("-.", "^")}
LBL = {"TrustGuard": "TrustGuard", "Kernel-only": "Kernel-only (AgentSight class)", "Application-only": "Application-only (BlockA2A class)"}
DETS = list(COL)
def rows(n):
    with open(os.path.join(D, n)) as f: return list(csv.DictReader(f))
def check(name, got, exp, tol):
    print(f"{name}: {got:.4f} (expected {exp})")
    if abs(got - exp) > tol: sys.exit("CHECK FAILED - nothing saved for this figure")
def save(f, n):
    p = os.path.join(OUT, n + ".png")
    if os.path.exists(p): sys.exit(f"{p} exists - refusing to overwrite")
    f.savefig(p, dpi=300, bbox_inches="tight", pad_inches=0.08); plt.close(f); print("wrote", p)

# Figure 24 ROC
roc = defaultdict(lambda: ([], []))
for r in rows("roc_replication.csv"):
    roc[r["detector"]][0].append(float(r["fpr"])); roc[r["detector"]][1].append(float(r["tpr"]))
op = {r["detector"]: r for r in rows("operating_points.csv")}
for d, e in zip(DETS, [0.829, 0.784, 0.551]): check("AUC " + d, float(op[d]["auc"]), e, 0.0005)
f, ax = plt.subplots(figsize=(7.5, 6.2))
ax.plot([0, 1], [0, 1], color="#9E9E9E", lw=1.2, ls=":", label="Chance (AUC = 0.50)")
for d in DETS:
    ls, mk = STY[d]
    ax.plot(roc[d][0], roc[d][1], ls, color=COL[d], lw=2.6, label=f"{LBL[d]}  (AUC = {float(op[d]['auc']):.3f})")
    ax.plot(float(op[d]["fpr"]), float(op[d]["tpr"]), mk, ms=11, color=COL[d], mec="white", mew=1.8, zorder=5)
ax.annotate("TrustGuard operating point\n(FPR 3.0%, TPR 68.0%)", xy=(float(op["TrustGuard"]["fpr"]), float(op["TrustGuard"]["tpr"])),
            xytext=(0.12, 0.88), fontsize=10, color=TG, weight="bold", arrowprops=dict(arrowstyle="->", color=TG, lw=1.4))
ax.set_xlim(0, 1); ax.set_ylim(0, 1.02); ax.set_xlabel("False-positive rate"); ax.set_ylabel("True-positive rate")
ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=1, frameon=False)
ax.text(0.98, 0.04, "markers: frozen operating points", ha="right", fontsize=9.5, style="italic", color="#666666")
save(f, "Figure24_roc_curves")

# Figure 25 TTD
ttd = defaultdict(list)
for r in rows("ttd_replication.csv"): ttd[r["detector"]].append(float(r["ttd_s"]))
for d, n, m in zip(DETS, [66, 45, 23], [22.5, 24.4, 57.4]):
    if len(ttd[d]) != n: sys.exit(f"n mismatch for {d}")
    check("median TTD " + d, float(np.median(ttd[d])), m, 0.05)
f, ax = plt.subplots(figsize=(9.5, 5))
for d in DETS:
    v = np.sort(ttd[d]); y = np.arange(1, len(v) + 1) / len(v); ls, mk = STY[d]
    ax.step(np.r_[5, v], np.r_[0, y], ls, where="post", color=COL[d], lw=2.6, label=f"{LBL[d]}  (n = {len(v)}, median {np.median(v):.1f} s)")
    ax.plot(np.median(v), 0.5, mk, ms=10, color=COL[d], mec="white", mew=1.5, zorder=5)
ax.axvspan(5, 10, color=RED, alpha=0.06); ax.axvline(10, color=RED, lw=1.8, ls="--")
ax.text(10.5, 0.93, "10-s persistence floor\n(two-of-three rule)", fontsize=10, color=RED, weight="bold", va="top")
ax.axhline(0.5, color="#9E9E9E", lw=1, ls=":"); ax.text(290, 0.52, "median", ha="right", fontsize=9.5, color="#666666")
ax.set_xscale("log"); ax.set_xlim(5, 300); t = [5, 10, 20, 50, 100, 200, 300]
ax.xaxis.set_major_locator(FixedLocator(t)); ax.xaxis.set_major_formatter(FixedFormatter([str(x) for x in t])); ax.xaxis.set_minor_locator(NullLocator())
ax.set_ylim(0, 1.03); ax.set_xlabel("Time to detection (s, logarithmic scale)"); ax.set_ylabel("Fraction of detected attacks")
ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=1, frameon=False)
save(f, "Figure25_time_to_detection")

# Figure 27 health gate
g = sorted(rows("health_gate_round2.csv"), key=lambda r: float(r["trial_start"]))
seg = np.array([int(float(r["segment"])) for r in g]); f4 = np.array([float(r["median_f4"]) for r in g]); held = np.array([int(float(r["held"])) for r in g]); x = np.arange(len(g))
for s, (n, h) in {1: (177, 0), 2: (80, 80), 3: (240, 0)}.items():
    if (seg == s).sum() != n or held[seg == s].sum() != h: sys.exit(f"segment {s} count mismatch")
check("seg1 max", f4[seg == 1].max(), 0.018, 0.0005); check("seg2 min", f4[seg == 2].min(), 0.178, 0.0005); check("seg3 max", f4[seg == 3].max(), 0.021, 0.0005)
f, ax = plt.subplots(figsize=(10, 5))
x2 = x[seg == 2]; ax.axvspan(x2.min() - 0.5, x2.max() + 0.5, color="#FFEBEE", zorder=0)
ax.axhspan(0.10, 0.75, color=RED, alpha=0.05, zorder=0)
ax.scatter(x[seg == 1], f4[seg == 1], s=22, color=TG, edgecolor="white", lw=0.4, zorder=3, label="Segment 1 (healthy): 0/177 held")
ax.scatter(x2, f4[seg == 2], s=30, marker="X", color=RED, edgecolor="white", lw=0.4, zorder=4, label="Segment 2 (faulty boot): 80/80 held")
ax.scatter(x[seg == 3], f4[seg == 3], s=22, marker="s", color="#5B8FD6", edgecolor="white", lw=0.4, zorder=3, label="Segment 3 (healthy): 0/240 held")
ax.axhline(0.10, color="#333333", lw=1.8, ls="--"); ax.text(len(x) - 2, 0.108, "gate threshold 0.10", ha="right", va="bottom", fontsize=10.5, weight="bold")
ax.set_yscale("symlog", linthresh=0.01, linscale=0.5); ax.set_ylim(0, 0.75)
yt = [0, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5]
ax.yaxis.set_major_locator(FixedLocator(yt)); ax.yaxis.set_major_formatter(FixedFormatter(["0", "0.01", "0.02", "0.05", "0.10", "0.20", "0.50"])); ax.yaxis.set_minor_locator(NullLocator())
for s, lab, y, c in [(1, f"max {f4[seg==1].max():.3f}", 0.03, TG), (2, f"min {f4[seg==2].min():.3f}", 0.135, RED), (3, f"max {f4[seg==3].max():.3f}", 0.03, "#5B8FD6")]:
    ax.text(x[seg == s].mean(), y, lab, ha="center", fontsize=10.5, weight="bold", color=c, bbox=dict(boxstyle="round,pad=0.2", fc="white", ec=c, lw=1))
ax.set_xlim(-5, len(x) + 4); ax.set_xlabel("Pre-trial check (chronological order)"); ax.set_ylabel("Median $f_4$ over the previous 15 min")
ax.grid(axis="x", visible=False); ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=3, frameon=False, fontsize=9.8)
save(f, "Figure27_health_gate")
print("all three thesis figures written")
