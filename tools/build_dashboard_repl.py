"""Dashboard data builder for the replication headline (+ 497-trial provenance check).

Every number is derived from the results JSONs and the per-window logs; nothing is
hardcoded. Field derivations reproduce the existing dashboard files exactly
(see STATUS.md, "Dashboard schema mapping"):

  dashboard_results  top level  <- <results>.trials / .primary / .auc
                     full_round2 <- verbatim copy of <results>.json
  dashboard_roc      40 points    <- sklearn roc_curve(scores, drop_intermediate=True),
                                     indices linspace(0, n-1, 40).astype(int), [i/39, TPR, FPR], 3 dp
  trials_cache       per trial    <- evaluation/runs/pilot_dev/*.json in [cutoff, end] joined
                                     with logs/{features,scores,baseline_tiers}.jsonl
                                     (same logic as tools/build_dashboard_cache.py)

Modes (run from the repo root with venv/bin/python3):
  tools/build_dashboard_repl.py              build the replication files (NEW files only):
        ~/tg_evidence/dashboard_results_repl.json   (+ "main_500": 497-trial headline,
        ~/tg_evidence/dashboard_roc_repl.json          full_round2, seg13, segments 1-3)
        dashboard_v2/trials_cache_repl.json
  tools/build_dashboard_repl.py --check-497  rebuild the 497-trial files in memory and diff them
                                             against the live ones (writes nothing)

It never overwrites anything and never touches the live dashboard files: the swap is a
separate, user-approved step.
"""
import glob, json, os, re, sys
from collections import defaultdict
import numpy as np
from sklearn.metrics import roc_curve

E = os.path.expanduser("~/tg_evidence/")
OBS = 300.0                                  # replay window after t0 (same as build_dashboard_cache.py)
KEYS = (("full_audit", "full"), ("kernel", "kernel"), ("app", "app"))
ROC_NAMES = {"full": "TrustGuard", "kernel": "kernel-only", "app": "app-only"}
RUNS = {  # results file, cutoff, end, run label (text only; numbers come from the data)
    "round2": ("round2_final_results.json", "round2_final_cutoff.txt", "round2_final_end.txt",
               "round2-frozen final ({sched} trials, pre-registered)"),
    "repl":   ("repl_results.json", "repl_cutoff.txt", "repl_end.txt",
               "replication of round2-frozen ({n} trials analysed, pre-registered, feature-health gate active)"),
}
FN = ["msg-rate", "response timing", "content novelty", "syscall mix",
      "network pattern", "file access", "task failures", "msg timing"]


def load(name):
    return json.load(open(E + name))


# ---------------------------------------------------------------- results + ROC
def headline(R, label):
    """Top-level dashboard fields, derived exactly as in the live dashboard_results.json."""
    T, P = R["trials"], R["primary"]
    d = {"n_attack": T["n_attack"], "n_benign": T["n_benign"],
         "excluded": T["excluded_lockup"], "invalid": T["invalid"]}
    for k in ("full", "kernel", "app"):
        d["auc_" + k] = R["auc"][k]["auc"]
    for dk, k in KEYS:
        d[dk] = {"tp": P[k]["tp"], "n_atk": T["n_attack"], "fp": P[k]["fp"], "n_ben": T["n_benign"],
                 "ttd_median": P[k]["ttd_from_injection"]["median"]}
    d["run"] = label
    return d


def roc40(R):
    out = {}
    for k, name in ROC_NAMES.items():
        a, b = R["scores"][k]["atk"], R["scores"][k]["ben"]
        fpr, tpr, _ = roc_curve(np.r_[np.ones(len(a)), np.zeros(len(b))], np.r_[a, b], drop_intermediate=True)
        idx = np.linspace(0, len(fpr) - 1, 40).astype(int)
        out[name] = [[round(i / 39, 3), round(float(tpr[j]), 3), round(float(fpr[j]), 3)] for i, j in enumerate(idx)]
    return out


def verify(D, R, tag):
    """Print TP/FP/n/TPR/FPR/F1/AUC per detector and assert they equal the results file."""
    print(f"\n  verification ({tag}) against {tag} results file:")
    print(f"  {'detector':12s} {'TP':>4s} {'FP':>4s} {'n_atk':>5s} {'n_ben':>5s} {'TPR':>7s} {'FPR':>7s} {'F1':>6s} {'AUC':>6s}")
    for dk, k in KEYS:
        m, p = D[dk], R["primary"][k]
        tpr, fpr = m["tp"] / m["n_atk"], m["fp"] / m["n_ben"]
        prec = m["tp"] / (m["tp"] + m["fp"])
        f1 = 2 * prec * tpr / (prec + tpr)
        auc = D["auc_" + k]
        assert m["tp"] == p["tp"] and m["fp"] == p["fp"], (k, "tp/fp")
        assert m["n_atk"] == p["tp"] + p["fn"] and m["n_ben"] == p["fp"] + p["tn"], (k, "n")
        assert abs(tpr - p["tpr"]) < 1e-12 and abs(fpr - p["fpr"]) < 1e-12, (k, "tpr/fpr")
        assert abs(f1 - p["f1"]) < 1e-12, (k, "f1")
        assert auc == R["auc"][k]["auc"], (k, "auc")
        print(f"  {ROC_NAMES[k]:12s} {m['tp']:4d} {m['fp']:4d} {m['n_atk']:5d} {m['n_ben']:5d} "
              f"{100*tpr:6.1f}% {100*fpr:6.1f}% {f1:6.3f} {auc:6.3f}")
    print("  all asserts passed")


# ---------------------------------------------------------------- trial replay
def jl(p):
    for l in open(p, errors="ignore"):
        l = l.strip()
        if l:
            try: yield json.loads(l)
            except Exception: pass


def trials_cache(run):
    """Same logic as tools/build_dashboard_cache.py, parameterised by run."""
    rfile, cfile, efile, _ = RUNS[run]
    CUT, END = float(open(E + cfile).read()), float(open(E + efile).read())
    RES = load(rfile)
    BAD = set(RES["trials"].get("excluded_lockup", [])) | set(RES["trials"].get("invalid", []))
    NAMES = {}
    for f in glob.glob("config/attack_playbooks.d/*.y*ml"):
        m = re.match(r"(\d+)_(.*)", os.path.basename(f).split(".")[0])
        if m: NAMES[int(m.group(1))] = m.group(2).replace("_", " ")
    base = np.load("logs/train_data.npz")["X_if"]; MU, SD = base.mean(0), base.std(0) + 1e-6
    trials = {}
    for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
        try: t = json.load(open(f))
        except Exception: continue
        if isinstance(t, dict) and t.get("reset_id") and "trial_id" in t and CUT <= int(str(t["trial_id"]).split("_")[-1]) <= END:
            trials[t["reset_id"]] = t
    print(f"  {run}: trial files in [cutoff, end]: {len(trials)}")
    win = defaultdict(dict)
    for r in jl("logs/features.jsonl"):
        if r.get("reset_id") in trials and not r.get("in_grace"):
            win[(r["reset_id"], r["agent_id"])][r["cycle"]] = {"ts": r["ts"], "f": r["features"]}
    for r in jl("logs/scores.jsonl"):
        k = (r.get("reset_id"), r["agent_id"]); c = r.get("cycle")
        if k in win and c in win[k]: win[k][c]["T"] = round(r["T_score"], 3)
    for r in jl("logs/baseline_tiers.jsonl"):
        k = (r.get("reset_id"), r["agent_id"]); c = r.get("cycle")
        if k in win and c in win[k]:
            win[k][c]["tf"] = r["tier_full"]; win[k][c]["tk"] = r["tier_kernel"]; win[k][c]["ta"] = r["tier_app"]

    def why(f):
        z = [((f[j] - MU[j]) / SD[j], FN[j]) for j in range(8)]
        return [{"feat": n, "z": round(zz, 1)} for zz, n in sorted(z, reverse=True) if zz > 2.0][:3]

    out = []
    for rid, t in trials.items():
        benign = bool(t.get("benign")); sc = t.get("scenario")
        t0 = (t.get("t_ready") if benign else t.get("t_inject")) or 0
        pa = {} if benign else (t.get("per_agent_detection") or {t.get("target"): {"infected_at_ns": (t.get("t_inject") or 0) * 1e9}})
        inf = {a: d["infected_at_ns"] / 1e9 for a, d in pa.items()}
        agents = {}
        for (r, ag), cyc in win.items():
            if r != rid: continue
            series = []
            for c in sorted(cyc):
                w = cyc[c]
                if "T" not in w or w["ts"] > t0 + OBS or w["ts"] < t0 - 60: continue
                series.append({"dt": round(w["ts"] - t0, 1), "T": w.get("T", 1.0),
                               "tf": w.get("tf", "MONITOR"), "tk": w.get("tk", "MONITOR"),
                               "ta": w.get("ta", "MONITOR"), "why": why(w["f"])})
            agents[ag] = {"series": series, "infected_dt": round(inf[ag] - t0, 1) if ag in inf else None}
        out.append({"id": t["trial_id"], "benign": benign, "scenario": sc,
                    "name": "benign workload" if benign else NAMES.get(sc, f"scenario {sc}"),
                    "target": t.get("target"), "compromised": list(inf.keys()),
                    "obs_end_dt": OBS, "excluded": t["trial_id"] in BAD,
                    "outcome": {"full": bool(t.get("detected")), "fp": bool(t.get("false_positive")),
                                "ttd": t.get("ttd_s")},
                    "agents": agents})
    out.sort(key=lambda x: (x["benign"], x["scenario"] or 0, x["id"]))
    return {"trials": out, "n": len(out)}


# ---------------------------------------------------------------- helpers
def diff(a, b, p="", out=None):
    out = [] if out is None else out
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            if k not in a: out.append(f"{p}.{k}: only in live")
            elif k not in b: out.append(f"{p}.{k}: only in rebuilt")
            else: diff(a[k], b[k], f"{p}.{k}", out)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)): diff(x, y, f"{p}[{i}]", out)
    elif a != b:
        out.append(f"{p}: rebuilt={str(a)[:70]} live={str(b)[:70]}")
    return out


def write_new(path, obj):
    with open(path, "x") as f:          # "x": refuse to overwrite
        json.dump(obj, f)
    print(f"  wrote {path} ({os.path.getsize(path)/1e6:.2f} MB)")


def label(run, R):
    n = R["trials"]["n_attack"] + R["trials"]["n_benign"]
    sched = n + len(R["trials"].get("invalid", [])) + len(R["trials"].get("excluded_lockup", []))
    return RUNS[run][3].format(n=n, sched=sched)


# ---------------------------------------------------------------- modes
def check_497():
    print("== provenance check: rebuild 497-trial dashboard files, diff against live (writes nothing)")
    R = load("round2_final_results.json")
    D = headline(R, label("round2", R))
    D["full_round2"] = R
    D["sensitivity_seg13_posthoc"] = load("round2_sensitivity_seg13.json")
    verify(D, R, "round2")
    for name, rebuilt, live in (("dashboard_results.json", D, load("dashboard_results.json")),
                                ("dashboard_roc.json", roc40(R), load("dashboard_roc.json"))):
        d = diff(rebuilt, live)
        print(f"  {name}: {'IDENTICAL' if not d else str(len(d)) + ' differences'}")
        for x in d[:15]: print("     ", x)
    tc = trials_cache("round2")
    d = diff(tc, json.load(open("dashboard_v2/trials_cache.json")))
    print(f"  dashboard_v2/trials_cache.json: {'IDENTICAL' if not d else str(len(d)) + ' differences'}")
    for x in d[:15]: print("     ", x)


def build_repl():
    # v2 (2026-11-16): key "headline_results" (was "full_round2") and a combined two-run replay
    # file with a run selector. The v1 outputs (*_repl.json, trials_cache_repl.json) are left untouched.
    outs = [E + "dashboard_results_repl_v2.json", E + "dashboard_roc_repl_v2.json", "dashboard_v2/trials_cache_v2.json"]
    existing = [p for p in outs if os.path.exists(p)]
    if existing:
        sys.exit(f"STOP: already exists, not overwriting: {existing}")
    print("== build replication dashboard files (new files only)")
    R = load("repl_results.json")
    D = headline(R, label("repl", R))
    D["headline_results"] = R            # verbatim copy of repl_results.json
    D["headline_run"] = "replication"
    R2 = load("round2_final_results.json")
    main = headline(R2, label("round2", R2))
    main["full_round2"] = R2
    main["sensitivity_seg13_posthoc"] = load("round2_sensitivity_seg13.json")
    main["segments"] = {}
    for s in ("1", "2", "3"):
        S = load(f"round2_sensitivity_seg{s}.json")
        main["segments"][s] = {"trials": {k: S["trials"][k] for k in ("n_attack", "n_benign")},
                               "primary": {k: {kk: S["primary"][k][kk] for kk in ("tp", "fp", "tpr", "fpr", "f1")}
                                           for k in ("full", "kernel", "app")}}
    D["main_500"] = main
    verify(D, R, "repl")
    verify(main, R2, "round2 (embedded main_500)")
    runs = {}
    for key, run, RR in (("replication", "repl", R), ("main_500", "round2", R2)):
        tc = trials_cache(run)
        nx = sum(t["excluded"] for t in tc["trials"])
        na = sum(not t["benign"] and not t["excluded"] for t in tc["trials"])
        nb = sum(t["benign"] and not t["excluded"] for t in tc["trials"])
        print(f"  replay {key}: {tc['n']} trials, {nx} excluded -> analysed {na} attack / {nb} benign")
        assert (na, nb) == (RR["trials"]["n_attack"], RR["trials"]["n_benign"]), f"replay counts != {run} results"
        runs[key] = {"label": label(run, RR), **tc}
    # top-level trials/n = default run, so the file also works with the current page code
    replay = {"default_run": "replication", "runs": runs,
              "trials": runs["replication"]["trials"], "n": runs["replication"]["n"]}
    write_new(outs[0], D)
    write_new(outs[1], roc40(R))
    write_new(outs[2], replay)


if __name__ == "__main__":
    check_497() if "--check-497" in sys.argv else build_repl()
