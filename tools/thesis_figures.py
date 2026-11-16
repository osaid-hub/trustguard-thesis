"""Thesis figures 20-27 (300 dpi PNG) -> figures/thesis/. Every plotted number is read from the
results/evidence files named below; nothing is hardcoded except labels and colours. Refuses to
overwrite an existing figure; writes figures/thesis/manifest.json (sources + sha256 of every input/output).

  Fig 20  TPR / FPR by detector, Wilson 95% CI            repl_results.json  primary
  Fig 21  per-scenario detection heatmap                  repl_results.json  per_scenario
  Fig 22  TPR at matched FPR budgets, OOB 95% CI bands    repl_results.json  matched
  Fig 23  ROC (trial-level score) + AUC [CI] in legend    repl_results.json  scores, auc
  Fig 24  TTD from injection by detector + floor line     repl_results.json  ttd_lists; floor from config
  Fig 25  497 run by segment: TPR / FPR per detector      round2_sensitivity_seg{1,2,3}.json primary
  Fig 26  health-gate median f4 per segment + threshold   round2_health_gate_retro.json
  Fig 27  H3: whole-VM CPU A vs B with 95% CI             overhead_baseline_results.json
Run from the repo root:  venv/bin/python3 tools/thesis_figures.py [--outdir figures/thesis_r2]
r2 (2026-11-17): label layout fixed in Fig 20 (values above the CI) and Fig 26 (labels clear of title/threshold).
"""
import glob, hashlib, json, os, re, sys
import numpy as np
import yaml
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import roc_curve

E = os.path.expanduser("~/tg_evidence/"); DPI = 300
OUTD = sys.argv[sys.argv.index("--outdir") + 1] if "--outdir" in sys.argv else "figures/thesis"
os.makedirs(OUTD, exist_ok=True)
DET = [("full", "TrustGuard"), ("kernel", "Kernel-only"), ("app", "App-only")]
COL = {"full": "#1f6fb4", "kernel": "#e08214", "app": "#7b5ea7"}
plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False, "savefig.bbox": "tight"})
used, made = {}, {}


def load(name):
    p = E + name; used[name] = hashlib.sha256(open(p, "rb").read()).hexdigest(); return json.load(open(p))


def save(fig, name):
    p = f"{OUTD}/{name}"
    if os.path.exists(p): sys.exit(f"STOP: {p} exists - not overwriting.")
    fig.savefig(p, dpi=DPI); plt.close(fig); made[name] = hashlib.sha256(open(p, "rb").read()).hexdigest(); print("wrote", p)


R = load("repl_results.json"); P = R["primary"]; nA, nB = R["trials"]["n_attack"], R["trials"]["n_benign"]
RUN = f"pre-registered replication ({nA} attack / {nB} benign trials)"

# ---- Fig 20
fig, ax = plt.subplots(figsize=(6.4, 3.8)); x = np.arange(len(DET)); w = 0.36
for j, (m, lab, ci) in enumerate((("tpr", "TPR", "tpr_ci"), ("fpr", "FPR", "fpr_ci"))):
    v = np.array([P[k][m] for k, _ in DET]) * 100; lo = np.array([P[k][ci][0] for k, _ in DET]) * 100; hi = np.array([P[k][ci][1] for k, _ in DET]) * 100
    b = ax.bar(x + (j - 0.5) * w, v, w, yerr=[v - lo, hi - v], capsize=4, label=lab + " (Wilson 95% CI)",
               color=[COL[k] for k, _ in DET], alpha=1.0 if j == 0 else 0.45, edgecolor="black", linewidth=0.5)
    for xi, vi, hii in zip(x + (j - 0.5) * w, v, hi): ax.text(xi, hii + 1.5, f"{vi:.1f}%", ha="center", va="bottom", fontsize=8)
ax.set_xticks(x, [d for _, d in DET]); ax.set_ylabel("%"); ax.set_ylim(0, 100); ax.legend(frameon=False, fontsize=8)
ax.set_title(f"Fig 20. Detection (TPR) and false-alarm rate (FPR)\n{RUN}", fontsize=10); save(fig, "fig20_tpr_fpr_replication.png")

# ---- Fig 21
names = {int(re.match(r"(\d+)_", os.path.basename(f)).group(1)): os.path.basename(f).split(".")[0].split("_", 1)[1].replace("_", " ")
         for f in glob.glob("config/attack_playbooks.d/*.yaml")}
names.setdefault(2, "black-box adaptive evasion")
ps = R["per_scenario"]; sc = sorted(ps, key=int)
M = np.array([[ps[s][k] / ps[s]["n"] for k, _ in DET] for s in sc])
fig, ax = plt.subplots(figsize=(5.6, 5.4)); im = ax.imshow(M, cmap="RdYlGn", vmin=0, vmax=1, aspect="auto")
for i, s in enumerate(sc):
    for j, (k, _) in enumerate(DET): ax.text(j, i, f"{ps[s][k]}/{ps[s]['n']}", ha="center", va="center", fontsize=9)
ax.set_xticks(range(len(DET)), [d for _, d in DET]); ax.set_yticks(range(len(sc)), [f"S{s} {names.get(int(s), '')}" for s in sc], fontsize=8)
fig.colorbar(im, ax=ax, fraction=0.04, label="detection rate"); ax.set_title(f"Fig 21. Detected / attack trials per scenario\n{RUN}", fontsize=10)
save(fig, "fig21_per_scenario_heatmap_replication.png")

# ---- Fig 22
MM = R["matched"]; B = sorted(MM, key=float); bx = [100 * float(b) for b in B]
fig, ax = plt.subplots(figsize=(6.0, 3.9))
for k, lab in DET:
    y = [100 * MM[b][k]["oob_tpr"] for b in B]; lo = [100 * MM[b][k]["oob_tpr_ci"][0] for b in B]; hi = [100 * MM[b][k]["oob_tpr_ci"][1] for b in B]
    ax.plot(bx, y, "o-", color=COL[k], label=lab); ax.fill_between(bx, lo, hi, color=COL[k], alpha=0.15)
ax.set_xticks(bx, [f"≤{v:.0f}%" for v in bx]); ax.set_xlabel("false-positive budget"); ax.set_ylabel("out-of-bag TPR (%)"); ax.set_ylim(0, 100)
ax.legend(frameon=False, fontsize=8, loc="lower right")
ax.set_title(f"Fig 22. TPR at matched FPR budgets (pre-registered OOB bootstrap, 95% CI bands)\n{RUN}", fontsize=9.5)
save(fig, "fig22_matched_fpr_replication.png")

# ---- Fig 23
fig, ax = plt.subplots(figsize=(5.0, 4.8))
for k, lab in DET:
    a, b = R["scores"][k]["atk"], R["scores"][k]["ben"]
    fpr, tpr, _ = roc_curve(np.r_[np.ones(len(a)), np.zeros(len(b))], np.r_[a, b])
    au = R["auc"][k]; ax.plot(fpr, tpr, color=COL[k], lw=1.8, label=f"{lab}  AUC {au['auc']:.3f} [{au['ci'][0]:.3f}, {au['ci'][1]:.3f}]")
ax.plot([0, 1], [0, 1], ":", color="grey", lw=1); ax.set_xlabel("false positive rate"); ax.set_ylabel("true positive rate")
ax.set_xlim(0, 1); ax.set_ylim(0, 1.01); ax.legend(frameon=False, fontsize=8, loc="lower right")
ax.set_title(f"Fig 23. ROC, trial-level score = 1 − min 3-window rolling trust\n(each point = one score threshold) {RUN}", fontsize=9)
save(fig, "fig23_roc_replication.png")

# ---- Fig 24
C = yaml.safe_load(open("config/trustguard_config.yaml")); PT = C["policy_translator"]; WIN = float(C["system"]["evaluation_window_seconds"])
floor = {"full": (int(PT["escalation_k"]) - 1) * WIN if int(PT["escalation_k"]) > 0 else float(PT["hold_period_seconds"])}
for k in ("kernel", "app"):
    a = C["ablations"][k]; floor[k] = (int(a["escalation_k"]) - 1) * WIN if int(a["escalation_k"]) > 0 else float(PT["hold_period_seconds"])
assert len(set(floor.values())) == 1, floor
FL = floor["full"]; L = R["ttd_lists"]
fig, ax = plt.subplots(figsize=(6.2, 4.0)); data = [np.asarray(L[k], float) for k, _ in DET]
ax.boxplot(data, positions=range(len(DET)), widths=0.5, showfliers=False, medianprops={"color": "black"})
rng = np.random.default_rng(0)
for i, (k, _) in enumerate(DET): ax.scatter(i + rng.uniform(-0.15, 0.15, len(data[i])), data[i], s=10, color=COL[k], alpha=0.7, zorder=3)
ax.axhline(FL, color="red", ls="--", lw=1)
ax.text(len(DET) - 0.5, FL, f" persistence floor {FL:.0f} s\n (≥2 qualifying windows)", color="red", fontsize=7.5, va="bottom", ha="right")
ax.set_yscale("log"); ax.set_xticks(range(len(DET)), [f"{d}\n(n={len(data[i])} detected)" for i, (_, d) in enumerate(DET)])
ax.set_ylabel("time to detect from injection (s, log scale)")
ax.set_title(f"Fig 24. TTD from injection, detected attack trials (live tiers)\n{RUN}", fontsize=10)
save(fig, "fig24_ttd_replication.png")

# ---- Fig 25
S = {s: load(f"round2_sensitivity_seg{s}.json") for s in ("1", "2", "3")}
lab_seg = {"1": "Segment 1\n(healthy)", "2": "Segment 2\n(faulty VM boot)", "3": "Segment 3\n(healthy)"}
fig, axs = plt.subplots(1, 2, figsize=(9.0, 3.8), sharey=True); x = np.arange(3); w = 0.26
for ax, (m, ci, title) in zip(axs, (("tpr", "tpr_ci", "TPR"), ("fpr", "fpr_ci", "FPR"))):
    for j, (k, d) in enumerate(DET):
        v = np.array([S[s]["primary"][k][m] for s in S]) * 100
        lo = np.array([S[s]["primary"][k][ci][0] for s in S]) * 100; hi = np.array([S[s]["primary"][k][ci][1] for s in S]) * 100
        ax.bar(x + (j - 1) * w, v, w, yerr=[v - lo, hi - v], capsize=3, color=COL[k], label=d, edgecolor="black", linewidth=0.4)
    ax.set_xticks(x, [lab_seg[s] + f"\n{S[s]['trials']['n_attack']} atk / {S[s]['trials']['n_benign']} ben" for s in S], fontsize=8)
    ax.set_title(title + " (Wilson 95% CI)", fontsize=10); ax.set_ylim(0, 105)
axs[0].set_ylabel("%"); axs[0].legend(frameon=False, fontsize=8)
n5 = sum(S[s]["trials"]["n_attack"] + S[s]["trials"]["n_benign"] for s in S)
fig.suptitle(f"Fig 25. Earlier pre-registered run ({n5} trials) by run segment; segment 2 = faulty VM boot after a VM kernel crash", fontsize=10)
save(fig, "fig25_round2_by_segment.png")

# ---- Fig 26
G = load("round2_health_gate_retro.json"); thr = G["rule"]["threshold"]
fig, ax = plt.subplots(figsize=(6.2, 3.9))
for i, s in enumerate(sorted(G["segments"])):
    v = np.array([t["median_f4"] for t in G["trials"] if str(t["segment"]) == s and t["median_f4"] is not None])
    held = G["segments"][s]["held"]; n = G["segments"][s]["n_trials"]
    ax.scatter(i + rng.uniform(-0.2, 0.2, len(v)), v, s=9, alpha=0.6, color="#b2182b" if s == "2" else "#2166ac")
    vmax_all = max(t["median_f4"] for t in G["trials"] if t["median_f4"] is not None)
    ax.text(i, vmax_all * 1.12, f"held {held}/{n}", ha="center", fontsize=8.5, fontweight="bold")
ax.set_ylim(-0.02, vmax_all * 1.22)
ax.axhline(thr, color="black", ls="--", lw=1); ax.text(-0.45, thr + 0.008, f"gate threshold {thr}", va="bottom", ha="left", fontsize=8)
ax.set_xticks(range(3), [lab_seg[s] for s in sorted(G["segments"])]); ax.set_ylabel(f"median f4 over last {G['rule']['window_s'] // 60} min at trial start")
ax.set_title("Fig 26. Feature-health gate applied retrospectively to the earlier run\n(post-hoc; the gate was pre-registered for the replication only)", fontsize=9.5)
save(fig, "fig26_health_gate_f4_by_segment.png")

# ---- Fig 27
O = load("overhead_baseline_results.json"); Cn = O["conditions"]; ncpu = O["header"]["ncpu"]; d = O["B_minus_A"]["vm_cpu_pct"]
fig, ax = plt.subplots(figsize=(5.6, 4.0)); labs = ["A: agents only\n(no TrustGuard)", "B: agents +\nTrustGuard"]
v = [Cn[c]["vm_cpu_pct"]["mean"] for c in ("A", "B")]; lo = [Cn[c]["vm_cpu_pct"]["ci95"][0] for c in ("A", "B")]; hi = [Cn[c]["vm_cpu_pct"]["ci95"][1] for c in ("A", "B")]
ax.bar([0, 1], v, 0.55, yerr=[np.subtract(v, lo), np.subtract(hi, v)], capsize=5, color=["#999999", COL["full"]], edgecolor="black", linewidth=0.5)
for i, vi in enumerate(v): ax.text(i, hi[i] + 0.15, f"{vi:.2f}%", ha="center", fontsize=9)
mB = Cn["B"]["main_py_cpu_vm_pct"]
ax.text(0.5, max(hi) * 1.32, f"B − A = {d['diff']:+.2f}% of VM [{d['ci95'][0]:.2f}, {d['ci95'][1]:.2f}]  (×{ncpu} = {d['diff'] * ncpu:+.2f}% of one core)\n"
        f"main.py own CPU in B: {mB['mean']:.2f}% of VM [{mB['ci95'][0]:.2f}, {mB['ci95'][1]:.2f}]", ha="center", fontsize=8)
ax.set_xticks([0, 1], labs); ax.set_ylabel(f"whole-VM CPU (% of {ncpu} vCPU), 95% CI"); ax.set_ylim(0, max(hi) * 1.6)
ax.set_title("Fig 27. H3 overhead: unprotected baseline (A) vs TrustGuard (B)\nA-B-A-B, 30-min blocks, CIs from 5-min batch means", fontsize=9.5)
save(fig, "fig27_h3_overhead.png")

man = f"{OUTD}/manifest.json"
if os.path.exists(man): sys.exit(f"STOP: {man} exists")
json.dump({"script": "tools/thesis_figures.py", "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(), "dpi": DPI,
           "inputs_sha256": {"~/tg_evidence/" + k: v for k, v in used.items()}, "figures_sha256": made,
           "persistence_floor_s": FL}, open(man, "x"), indent=1)
print("wrote", man)
