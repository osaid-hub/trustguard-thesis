"""RQ2 policy-oscillation analysis (Ch3 §3.8.7). Read-only; writes ONE new file:
~/tg_evidence/oscillation_results_v2.json (refuses to overwrite).
v2 (2026-11-17): scope limited to the trial itself. v1 (oscillation_results.json) used the whole
reset_id epoch, which for the last trial of a run runs on for hours of continuous operation; superseded.

Per run (round-2 497-trial run and the replication), for every analysed trial:
  * tier sequence per agent = logs/baseline_tiers.jsonl rows of the trial's reset_id, non-grace,
    ordered by cycle (one row per agent per 10-s window); detectors: TrustGuard (tier_full),
    kernel-only (tier_kernel), app-only (tier_app)
  * transitions = changes of tier between consecutive windows of the same agent
  * time of a change = cycle x evaluation_window_seconds (the policy clock, fix F1)
  * a trial is FLAGGED if any agent has more than two tier changes within 30 s,
    i.e. three changes with t[i+2] - t[i] <= 30 s
Scope: non-grace windows of the trial's reset_id from the reset up to the end of observation,
  t_end = (t_inject or t_ready) + trial.observation_seconds (as in round2_final_analysis.py).
Trial selection is identical to tools/round2_final_analysis.py / repl_analysis.py
(cutoff <= start <= end, valid, minus excluded_lockup); counts are asserted against the results files.
Run from the repo root:  venv/bin/python3 tools/oscillation_analysis.py
"""
import glob, hashlib, json, os, statistics, sys, time
from collections import Counter, defaultdict
import yaml

E = os.path.expanduser("~/tg_evidence/")
OUT = E + "oscillation_results_v2.json"
OBS = float(yaml.safe_load(open("config/trial_config.yaml"))["trial"]["observation_seconds"])
if os.path.exists(OUT):
    sys.exit(f"STOP: {OUT} already exists - not overwriting.")
WIN_S = float(yaml.safe_load(open("config/trustguard_config.yaml"))["system"]["evaluation_window_seconds"])
SPAN_S, MAX_CHANGES = 30.0, 2
DETS = {"TrustGuard": "tier_full", "kernel-only": "tier_kernel", "app-only": "tier_app"}
RUNS = {"round2_497": ("round2_final_results.json", "round2_final_cutoff.txt", "round2_final_end.txt"),
        "replication": ("repl_results.json", "repl_cutoff.txt", "repl_end.txt")}


def trials(run):
    rf, cf, ef = RUNS[run]
    R = json.load(open(E + rf)); CUT = float(open(E + cf).read()); END = float(open(E + ef).read())
    excl = set(R["trials"]["excluded_lockup"])
    T = {}
    for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
        try: t = json.load(open(f))
        except Exception: continue
        if not isinstance(t, dict) or "trial_id" not in t: continue
        s = int(str(t["trial_id"]).split("_")[-1])
        if CUT <= s <= END and t.get("valid") and t["trial_id"] not in excl:
            T[t["reset_id"]] = {"trial_id": t["trial_id"], "benign": bool(t.get("benign")), "scenario": t.get("scenario"),
                                "t_end": (t.get("t_inject") or t.get("t_ready") or s) + OBS}
    assert len(T) == R["trials"]["n_attack"] + R["trials"]["n_benign"], f"{run}: trial count != {rf}"
    return T


sel = {run: trials(run) for run in RUNS}
want = {rid: run for run, T in sel.items() for rid in T}
rows = defaultdict(list)                     # (run, reset_id, agent) -> [(cycle, tiers...)]
grace_rows = Counter()
for line in open("logs/baseline_tiers.jsonl", errors="ignore"):
    try: r = json.loads(line)
    except Exception: continue
    run = want.get(r.get("reset_id"))
    if run is None: continue
    if r.get("in_grace"): grace_rows[run] += 1; continue
    if r["ts"] > sel[run][r["reset_id"]]["t_end"]: continue
    rows[(run, r["reset_id"], r["agent_id"])].append((r["cycle"], r["tier_full"], r["tier_kernel"], r["tier_app"]))

out = {"analysis": "RQ2 policy oscillation (Ch3 3.8.7): tier transitions per trial; flag > 2 changes within 30 s",
       "definition": __doc__.split("Per run")[1].split("Run from")[0].strip(),
       "window_s": WIN_S, "observation_s": OBS, "supersedes": "oscillation_results.json (v1, whole reset_id epoch)", "span_s": SPAN_S, "max_changes_in_span": MAX_CHANGES,
       "script": "tools/oscillation_analysis.py", "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
       "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "runs": {}}
for run, T in sel.items():
    res = {"n_trials": len(T), "n_attack": sum(not t["benign"] for t in T.values()),
           "n_benign": sum(t["benign"] for t in T.values()), "grace_rows_skipped": grace_rows[run], "detectors": {}}
    for di, (dname, _) in enumerate(DETS.items()):
        per_trial, pairs, flagged, max_gap, windows = [], Counter(), [], 0, 0
        for rid, t in T.items():
            agents = [k for k in rows if k[0] == run and k[1] == rid]
            assert agents, f"{run}: no tier rows for {t['trial_id']}"
            n_tr, fl = 0, False
            for k in agents:
                seq = sorted(rows[k]); windows += len(seq)
                max_gap = max([max_gap] + [b[0] - a[0] for a, b in zip(seq, seq[1:])])
                ch = [(b[0] * WIN_S, a[1 + di], b[1 + di]) for a, b in zip(seq, seq[1:]) if a[1 + di] != b[1 + di]]
                n_tr += len(ch); pairs.update(f"{x}->{y}" for _, x, y in ch)
                if any(ch[i + MAX_CHANGES][0] - ch[i][0] <= SPAN_S for i in range(len(ch) - MAX_CHANGES)): fl = True
            per_trial.append({"trial_id": t["trial_id"], "benign": t["benign"], "transitions": n_tr, "flagged": fl})
            if fl: flagged.append(t["trial_id"])
        tr = [p["transitions"] for p in per_trial]
        dist = Counter(tr)
        res["detectors"][dname] = {
            "transitions_total": sum(tr), "per_trial_mean": statistics.mean(tr), "per_trial_median": statistics.median(tr),
            "per_trial_max": max(tr), "per_trial_distribution": {str(k): dist[k] for k in sorted(dist)},
            "trials_with_any_transition": sum(x > 0 for x in tr),
            "attack_mean": statistics.mean([p["transitions"] for p in per_trial if not p["benign"]]),
            "benign_mean": statistics.mean([p["transitions"] for p in per_trial if p["benign"]]),
            "transition_types": dict(pairs.most_common()),
            "flagged_trials_n": len(flagged), "flagged_trials": flagged,
            "windows_scanned": windows, "max_cycle_gap": max_gap, "per_trial": per_trial}
    out["runs"][run] = res

for run, res in out["runs"].items():
    print(f"\n== {run}: {res['n_trials']} trials ({res['n_attack']} attack / {res['n_benign']} benign), grace rows skipped {res['grace_rows_skipped']}")
    for d, x in res["detectors"].items():
        print(f"  {d:12s} transitions {x['transitions_total']:5d} | per trial mean {x['per_trial_mean']:.2f} median {x['per_trial_median']} max {x['per_trial_max']}"
              f" | atk {x['attack_mean']:.2f} ben {x['benign_mean']:.2f} | FLAGGED {x['flagged_trials_n']} | max cycle gap {x['max_cycle_gap']}")
        print(f"  {'':12s} types {x['transition_types']} | distribution {x['per_trial_distribution']}")
with open(OUT, "x") as f:
    json.dump(out, f, indent=1)
print("\nwritten:", OUT)
