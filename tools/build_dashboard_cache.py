"""Compact cache of FINAL-run trials for the replay dashboard. Pure join of
logged data: scores.jsonl (TrustGuard T + tier), baseline_tiers.jsonl (all
three detectors' live tiers), features.jsonl (feature deviations). No recompute."""
import glob, json, os, re
from collections import defaultdict
import numpy as np
E = os.path.expanduser("~/tg_evidence/"); OBS = 300.0
CUT = float(open(E + "round2_final_cutoff.txt").read()); END = float(open(E + "round2_final_end.txt").read())
RES = json.load(open(E + "round2_final_results.json"))
BAD = set(RES["trials"].get("excluded_lockup", [])) | set(RES["trials"].get("invalid", []))
FN = ["msg-rate", "response timing", "content novelty", "syscall mix",
      "network pattern", "file access", "task failures", "msg timing"]
NAMES = {}
for f in glob.glob("config/attack_playbooks.d/*.y*ml"):
    m = re.match(r"(\d+)_(.*)", os.path.basename(f).split(".")[0])
    if m: NAMES[int(m.group(1))] = m.group(2).replace("_", " ")
base = np.load("logs/train_data.npz")["X_if"]; MU, SD = base.mean(0), base.std(0) + 1e-6

def jl(p):
    for l in open(p):
        l = l.strip()
        if l:
            try: yield json.loads(l)
            except Exception: pass

trials = {}
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    try: t = json.load(open(f))
    except Exception: continue
    if isinstance(t, dict) and t.get("reset_id") and "trial_id" in t and CUT <= int(str(t["trial_id"]).split("_")[-1]) <= END:
        trials[t["reset_id"]] = t
print("final trials found:", len(trials))

win = defaultdict(dict)   # (rid, agent) -> cycle -> row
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
    out.append({
        "id": t["trial_id"], "benign": benign, "scenario": sc,
        "name": "benign workload" if benign else NAMES.get(sc, f"scenario {sc}"),
        "target": t.get("target"), "compromised": list(inf.keys()),
        "obs_end_dt": OBS, "excluded": t["trial_id"] in BAD,
        "outcome": {"full": bool(t.get("detected")), "fp": bool(t.get("false_positive")),
                    "ttd": t.get("ttd_s")},
        "agents": agents})
out.sort(key=lambda x: (x["benign"], x["scenario"] or 0, x["id"]))
os.makedirs("dashboard_v2", exist_ok=True)
json.dump({"trials": out, "n": len(out)}, open("dashboard_v2/trials_cache.json", "w"))
sz = os.path.getsize("dashboard_v2/trials_cache.json") / 1e6
print(f"wrote dashboard_v2/trials_cache.json ({sz:.1f} MB, {len(out)} trials)")
print("excluded/invalid flagged:", sum(1 for x in out if x["excluded"]))
