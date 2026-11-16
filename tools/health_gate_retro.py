"""Task 6a: health-gate retrospective on the 497-trial round-2 run (read-only; one NEW output file).

Applies the pre-registered feature-health gate (tools/health_gate.py: median f4 over the last
WIN_S seconds of non-grace windows, all agents, >= MIN_N windows, must be <= THR) at the start
of every analysed round-2 trial, as run_replication.sh does before each trial. The rule's
constants are parsed from tools/health_gate.py itself, so this cannot drift from the real gate.

Trials and segments are selected exactly as tools/round2_final_analysis.py does:
  trials  = evaluation/runs/pilot_dev/*.json with cutoff <= start <= end, valid, minus excluded_lockup
  segment = position of the start between [cutoff, resume times in round2_final_interruptions.txt, end]
Per-segment trial counts are asserted against round2_sensitivity_seg{1,2,3}.json.

Gate time = trial start (trial_id timestamp). In the live loop the gate ran a few seconds earlier.
Output: ~/tg_evidence/round2_health_gate_retro.json (refuses to overwrite).
Run from the repo root:  venv/bin/python3 tools/health_gate_retro.py
"""
import bisect, glob, hashlib, json, os, re, statistics, sys, time
from datetime import datetime

E = os.path.expanduser("~/tg_evidence/")
OUT = E + "round2_health_gate_retro.json"
if os.path.exists(OUT):
    sys.exit(f"STOP: {OUT} already exists - not overwriting.")

# ---- the gate rule, taken from the real gate script
src = open("tools/health_gate.py").read()
m = re.search(r'^P, WIN_S, THR, MIN_N = "([^"]+)", (\d+), ([\d.]+), (\d+)$', src, re.M)
assert m, "could not parse constants from tools/health_gate.py"
LOG, WIN_S, THR, MIN_N = m.group(1), int(m.group(2)), float(m.group(3)), int(m.group(4))
print(f"gate rule (from tools/health_gate.py): median f4 over {WIN_S}s of non-grace windows, >= {MIN_N} windows, <= {THR}")

# ---- trials and segments, as in round2_final_analysis.py
CUT = float(open(E + "round2_final_cutoff.txt").read()); END = float(open(E + "round2_final_end.txt").read())
RES = json.load(open(E + "round2_final_results.json"))
EXCL = set(RES["trials"]["excluded_lockup"])
R = [datetime.fromisoformat(mm.group(1).replace("Z", "+00:00")).timestamp()
     for mm in (re.match(r"(\S+) resume", l) for l in open(E + "round2_final_interruptions.txt")) if mm]
EDGES = [CUT] + R + [END + 1]
seg_of = lambda s: max(i for i in range(len(EDGES) - 1) if s >= EDGES[i]) + 1
T = []
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    try: t = json.load(open(f))
    except Exception: continue
    if not isinstance(t, dict) or "trial_id" not in t: continue
    s = int(str(t["trial_id"]).split("_")[-1])
    if CUT <= s <= END and t.get("valid") and t["trial_id"] not in EXCL:
        T.append({"trial_id": t["trial_id"], "start": s, "benign": bool(t.get("benign")), "segment": seg_of(s)})
T.sort(key=lambda x: x["start"])
assert len(T) == RES["trials"]["n_attack"] + RES["trials"]["n_benign"], "trial count != round2_final_results.json"

# ---- f4 of every non-grace window in the run period (+ one gate window before the cutoff)
ts, f4 = [], []
lo = CUT - WIN_S
for line in open(LOG, errors="ignore"):
    try: r = json.loads(line)
    except Exception: continue
    t0 = r.get("ts")
    if t0 is None or t0 < lo or t0 > END: continue
    if not r.get("in_grace") and r.get("features") and len(r["features"]) == 8:
        ts.append(t0); f4.append(r["features"][3])
order = sorted(range(len(ts)), key=ts.__getitem__); ts = [ts[i] for i in order]; f4 = [f4[i] for i in order]
print(f"non-grace windows in [cutoff-{WIN_S}s, end]: {len(ts)}")

# ---- apply the gate at each trial start
for t in T:
    a, b = bisect.bisect_left(ts, t["start"] - WIN_S), bisect.bisect_right(ts, t["start"])
    v = f4[a:b]
    t["n_windows"] = len(v)
    t["median_f4"] = float(statistics.median(v)) if v else None
    t["hold"] = len(v) < MIN_N or t["median_f4"] > THR
    t["hold_reason"] = ("too few windows" if len(v) < MIN_N else "median f4 > threshold") if t["hold"] else None

seg = {}
for k in sorted({t["segment"] for t in T}):
    S = [t for t in T if t["segment"] == k]
    ref = json.load(open(E + f"round2_sensitivity_seg{k}.json"))["trials"]
    assert len(S) == ref["n_attack"] + ref["n_benign"], f"segment {k} count != round2_sensitivity_seg{k}.json"
    meds = [t["median_f4"] for t in S if t["median_f4"] is not None]
    seg[str(k)] = {"n_trials": len(S), "n_attack": sum(not t["benign"] for t in S), "n_benign": sum(t["benign"] for t in S),
                   "held": sum(t["hold"] for t in S),
                   "held_too_few_windows": sum(t["hold_reason"] == "too few windows" for t in S),
                   "held_median_above_thr": sum(t["hold_reason"] == "median f4 > threshold" for t in S),
                   "median_f4_at_gate": {"min": min(meds), "median": statistics.median(meds), "max": max(meds)} if meds else None,
                   "start_utc": datetime.utcfromtimestamp(EDGES[k - 1]).strftime("%Y-%m-%dT%H:%M:%SZ")}

print(f"\n{'segment':8s} {'trials':>6s} {'held':>5s} {'(few win)':>9s} {'(f4>thr)':>8s}   median f4 at gate: min / median / max")
for k, d in seg.items():
    q = d["median_f4_at_gate"]
    print(f"{k:8s} {d['n_trials']:6d} {d['held']:5d} {d['held_too_few_windows']:9d} {d['held_median_above_thr']:8d}   "
          + (f"{q['min']:.3f} / {q['median']:.3f} / {q['max']:.3f}" if q else "-"))

doc = {"analysis": "post-hoc retrospective: pre-registered replication health gate applied to the round-2 (497-trial) run",
       "not_pre_registered_for_round2": True,
       "rule": {"source": "tools/health_gate.py", "log": LOG, "window_s": WIN_S, "threshold": THR, "min_windows": MIN_N,
                "gate_time": "trial start (trial_id timestamp)"},
       "segments_definition": "tools/round2_final_analysis.py: edges = cutoff, resume times in round2_final_interruptions.txt, end",
       "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
       "script": "tools/health_gate_retro.py",
       "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
       "health_gate_py_sha256": hashlib.sha256(src.encode()).hexdigest(),
       "features_log": {"path": LOG, "size_bytes": os.path.getsize(LOG), "windows_used": len(ts)},
       "segments": seg, "trials": T}
with open(OUT, "x") as fh:
    json.dump(doc, fh, indent=1)
print("\nwritten:", OUT)
