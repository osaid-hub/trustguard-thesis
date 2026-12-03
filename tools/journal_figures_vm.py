"""IEEE journal versions of thesis Figs 23, 24, 26 -> figures/journal_ieee/ (PDF + 600 dpi PNG, 3.5 in wide).
Plotting only: the data-loading lines are copied verbatim from tools/thesis_figures.py (line numbers noted);
no numbers are typed in. Verification values are printed and checked BEFORE anything is saved; any mismatch
stops the script without writing. Refuses to overwrite existing outputs.
Run from the repo root:  venv/bin/python3 tools/journal_figures_vm.py [--draft DIR] [--overwrite] [--leg24 LOC]
r2 (2026-11-18): operating-point legend entry, log-x TTD, symlog-y health gate with segment extremes.
"""
import hashlib, json, os, sys
import numpy as np
import yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ieee_style as S
S.apply()
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.transforms import blended_transform_factory
from matplotlib.lines import Line2D
from matplotlib.ticker import FixedLocator, NullLocator, ScalarFormatter
from sklearn.metrics import roc_curve

OUTD = sys.argv[sys.argv.index("--draft") + 1] if "--draft" in sys.argv else "figures/journal_ieee"
os.makedirs(OUTD, exist_ok=True)
W = 3.5
LEG24 = sys.argv[sys.argv.index("--leg24") + 1] if "--leg24" in sys.argv else "lower right"   # upper left overlapped the curves (checked visually 2026-11-18)
# detector keys as in thesis_figures.py:27, journal labels from ieee_style.STYLE
DET = [("full", "TrustGuard"), ("kernel", "Kernel-only"), ("app", "Application-only")]

# ---- data loading, verbatim from tools/thesis_figures.py
E = os.path.expanduser("~/tg_evidence/")                                   # l.24
used = {}                                                                  # l.30
def load(name):                                                            # l.33-34
    p = E + name; used[name] = hashlib.sha256(open(p, "rb").read()).hexdigest(); return json.load(open(p))
R = load("repl_results.json"); P = R["primary"]; nA, nB = R["trials"]["n_attack"], R["trials"]["n_benign"]   # l.43
# Fig 24 floor, l.92-97
C = yaml.safe_load(open("config/trustguard_config.yaml")); PT = C["policy_translator"]; WIN = float(C["system"]["evaluation_window_seconds"])
floor = {"full": (int(PT["escalation_k"]) - 1) * WIN if int(PT["escalation_k"]) > 0 else float(PT["hold_period_seconds"])}
for k in ("kernel", "app"):
    a = C["ablations"][k]; floor[k] = (int(a["escalation_k"]) - 1) * WIN if int(a["escalation_k"]) > 0 else float(PT["hold_period_seconds"])
assert len(set(floor.values())) == 1, floor
FL = floor["full"]; L = R["ttd_lists"]
G = load("round2_health_gate_retro.json"); thr = G["rule"]["threshold"]   # l.126

# ---- derived values (same definitions as thesis_figures.py l.83-85, 98, 129-130)
ROC = {}
for k, _ in DET:
    a, b = R["scores"][k]["atk"], R["scores"][k]["ben"]
    ROC[k] = roc_curve(np.r_[np.ones(len(a)), np.zeros(len(b))], np.r_[a, b])[:2]
AUC = {k: R["auc"][k]["auc"] for k, _ in DET}
TTD = {k: np.asarray(L[k], float) for k, _ in DET}
SEGS = sorted(G["segments"])
HELD = {s: (G["segments"][s]["held"], G["segments"][s]["n_trials"]) for s in SEGS}
TR = sorted(G["trials"], key=lambda t: t["start"])          # chronological by trial start
assert all(t["median_f4"] is not None for t in TR)

# ---- verification before saving
print(f"font: {font_manager.findfont(plt.rcParams['font.sans-serif'][0], fallback_to_default=False)}")
got = {"auc": tuple(round(AUC[k], 3) for k, _ in DET), "ttd_n": tuple(len(TTD[k]) for k, _ in DET),
       "ttd_median": tuple(round(float(np.median(TTD[k])), 1) for k, _ in DET), "held": tuple(HELD[s] for s in SEGS)}
exp = {"auc": (0.829, 0.784, 0.551), "ttd_n": (66, 45, 23), "ttd_median": (22.5, 24.4, 57.4), "held": ((0, 177), (80, 80), (0, 240))}
for key in exp: print(f"{key:11s} computed {got[key]}  expected {exp[key]}  {'OK' if got[key] == exp[key] else 'MISMATCH'}")
# cross-check the gate counts against the per-trial hold flags
assert all(sum(t["hold"] for t in TR if str(t["segment"]) == s) == HELD[s][0] and
           sum(str(t["segment"]) == s for t in TR) == HELD[s][1] for s in SEGS)
print(f"persistence floor {FL} s; max TTD {[round(float(TTD[k].max()), 1) for k, _ in DET]}")
if got != exp: sys.exit("STOP: verification mismatch - nothing saved.")
# Fig 26 annotations: per-segment extremes of the plotted values (r2), checked like the values above
EXT = {"1": ("max", max), "2": ("min", min), "3": ("max", max)}
ext = {s: round(EXT[s][1](t["median_f4"] for t in TR if str(t["segment"]) == s), 3) for s in SEGS}
exp_ext = {"1": 0.018, "2": 0.178, "3": 0.021}
print(f"seg extremes computed {ext}  expected {exp_ext}  {'OK' if ext == exp_ext else 'MISMATCH'}")
if ext != exp_ext: sys.exit("STOP: segment extreme mismatch - nothing saved.")
NAMES = ("fig23_roc_replication", "fig24_ttd_replication", "fig26_health_gate_f4_by_segment")
# r2: --overwrite replaces exactly these 6 outputs (user-approved 2026-11-18); otherwise refuse to overwrite
if "--overwrite" not in sys.argv:
    for n in NAMES:
        for ext_ in (".pdf", ".png"):
            if os.path.exists(f"{OUTD}/{n}{ext_}"): sys.exit(f"STOP: {OUTD}/{n}{ext_} exists - not overwriting.")

def fit(fig, w, h, pad=0.02):
    """Grow the canvas so the tight-cropped output of ieee_style.save() is exactly w x h inches."""
    fig.set_dpi(600)   # measure at the PNG dpi: text extents (mathtext) differ slightly at the 100-dpi default
    for _ in range(12):
        bb = fig.get_tightbbox(fig.canvas.get_renderer()); cw, ch = bb.width + 2 * pad, bb.height + 2 * pad
        fw, fh = fig.get_size_inches(); fig.set_size_inches(fw + (w - cw), fh + (h - ch))

# ---- Fig 23 ROC
fig, ax = plt.subplots(figsize=(W, 2.6))
ax.plot([0, 1], [0, 1], color=S.LIGHT, lw=0.6, zorder=1)
for k, lab in DET:
    c, ls, mk = S.STYLE[lab]; fpr, tpr = ROC[k]
    ax.plot(fpr, tpr, color=c, ls=ls, label=f"{lab} (AUC {AUC[k]:.3f})", zorder=2)
    filled = k == "full"
    ax.plot(P[k]["fpr"], P[k]["tpr"], mk, ms=4.5, mew=0.8, mec="white" if filled else c, mfc=c if filled else "white", zorder=4)
h_, l_ = ax.get_legend_handles_labels()
h_.append(Line2D([], [], ls="none", marker="o", ms=4.5, mew=0.8, mec="black", mfc="white")); l_.append("Frozen operating point")
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.set_xlabel("False-positive rate"); ax.set_ylabel("True-positive rate")
ax.legend(h_, l_, loc="lower right", handlelength=2.6)
fit(fig, 3.5, 2.6); S.save(fig, f"{OUTD}/fig23_roc_replication")

# ---- Fig 24 TTD ECDF (log x)
fig, ax = plt.subplots(figsize=(W, 2.2))
X0, X1 = 5, 300
for k, lab in DET:
    c, ls, _ = S.STYLE[lab]; v = np.sort(TTD[k]); y = np.arange(1, len(v) + 1) / len(v)
    assert v.min() >= X0 and v.max() <= X1
    ax.step(np.r_[X0, v, X1], np.r_[0, y, 1], where="post", color=c, ls=ls,
            label=f"{lab}\n(n={len(v)}, median {np.median(v):.1f} s)")
ax.axvline(FL, color=S.RUST, ls="--", lw=0.9)
ax.text(FL * 1.05, 0.75, f"{FL:.0f}-s persistence floor", rotation=90, fontsize=6.3, color=S.RUST, ha="left", va="center")
ax.set_xscale("log"); ax.set_xlim(X0, X1)
ax.xaxis.set_major_locator(FixedLocator([5, 10, 20, 50, 100, 200, 300])); ax.xaxis.set_major_formatter(ScalarFormatter())
ax.xaxis.set_minor_locator(NullLocator())
ax.set_ylim(0, 1.02); ax.set_xlabel("Time to detection (s, log scale)"); ax.set_ylabel("Fraction of detected attacks")
leg = ax.legend(loc=LEG24, fontsize=6.3, handlelength=1.3, handletextpad=0.4, labelspacing=0.35, borderaxespad=0.1)
# overlap check: no plotted curve point (densified steps) may fall inside the legend box
fig.canvas.draw(); lb = leg.get_window_extent(); print("Fig 24 legend box (data):", ax.transData.inverted().transform([[lb.x0, lb.y0], [lb.x1, lb.y1]]).round(3).tolist())
for ln in ax.get_lines():
    xy = ln.get_xydata()
    if len(xy) < 3: continue
    xs = np.repeat(xy[:, 0], 2)[1:]; ys = np.repeat(xy[:, 1], 2)[:-1]          # step corners
    xd = np.concatenate([np.geomspace(a, b, 30) for a, b in zip(xs[:-1], xs[1:])]); yd = np.concatenate([np.linspace(a, b, 30) for a, b in zip(ys[:-1], ys[1:])])
    px = ax.transData.transform(np.c_[xd, yd]); inside = (px[:, 0] > lb.x0) & (px[:, 0] < lb.x1) & (px[:, 1] > lb.y0) & (px[:, 1] < lb.y1)
    print(f"Fig 24 legend overlap with {ln.get_label()!r}: {int(inside.sum())} points")
fit(fig, 3.5, 2.2); S.save(fig, f"{OUTD}/fig24_ttd_replication")

# ---- Fig 26 health gate (symlog y)
fig, ax = plt.subplots(figsize=(W, 2.1))
mk = {"1": dict(marker="o", color=S.NAVY, mfc=S.NAVY, zorder=3),
      "2": dict(marker="x", color=S.K_GREY, zorder=4),
      "3": dict(marker="s", color=S.NAVY, mfc="white", zorder=3)}
x = np.arange(len(TR)); seg = np.array([str(t["segment"]) for t in TR]); f4 = np.array([t["median_f4"] for t in TR])
for s in SEGS:
    m = seg == s; ax.plot(x[m], f4[m], ls="none", ms=2.2, mew=0.6, **mk[s])
x2 = x[seg == "2"]; ax.axvspan(x2.min() - 0.5, x2.max() + 0.5, color="#f0f0f0", lw=0, zorder=0.1)
for s in SEGS[1:]: ax.axvline(x[seg == s].min() - 0.5, color=S.A_GREY, lw=0.6, zorder=1)
ax.axhline(thr, color=S.RUST, ls="--", lw=0.9, zorder=2)
ax.set_yscale("symlog", linthresh=0.01, linscale=0.5); ax.set_ylim(0, 0.6); ax.set_xlim(-5, len(TR) + 4)
YT = [0, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5]; ax.set_yticks(YT, [f"{t:g}" for t in YT]); ax.yaxis.set_minor_locator(NullLocator())
ax.text(len(TR) + 2, thr * 1.08, f"gate threshold {thr:.2f}", color=S.RUST, fontsize=6.3, ha="right", va="bottom")
for s in SEGS:
    m = seg == s; i = int(np.argmax(f4[m]) if EXT[s][0] == "max" else np.argmin(f4[m])); xi, yi = x[m][i], f4[m][i]
    up = EXT[s][0] == "max"
    if not up:   # segment 2: centred in the shaded band, between the threshold line and the lowest point
        ax.text((x[m].min() + x[m].max()) / 2, np.sqrt(thr * yi), f"{EXT[s][0]} {ext[s]:.3f}", fontsize=6, ha="center", va="center", zorder=5)
        continue
    ax.annotate(f"{EXT[s][0]} {ext[s]:.3f}", xy=(xi, yi), xytext=(0, 5 if up else -5), textcoords="offset points",
                fontsize=6, ha="center", va="bottom" if up else "top", color=S.NAVY if s != "2" else "black", zorder=5)
tr = blended_transform_factory(ax.transData, ax.transAxes)
for s in SEGS:
    xs = x[seg == s]; h, n = HELD[s]
    ax.text((xs.min() + xs.max()) / 2, 1.02, f"Seg. {s}:\n{h}/{n} held", transform=tr, fontsize=6.3, ha="center", va="bottom",
            bbox=dict(fc="white", ec="none", pad=0.6))
ax.set_xlabel("Pre-trial check (chronological)"); ax.set_ylabel("Median $f_4$ over 15 min")
fit(fig, 3.5, 2.1); S.save(fig, f"{OUTD}/fig26_health_gate_f4_by_segment")

print("inputs sha256:", used)
for n in sorted(os.listdir(OUTD)): print(f"{OUTD}/{n}  {os.path.getsize(f'{OUTD}/{n}'):,} B")
