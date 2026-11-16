"""P-H3 overhead analysis (task 6b) + replication decision latency. Read-only; writes NEW files only.

  venv/bin/python3 tools/overhead_analysis.py --in ~/tg_evidence/overhead_baseline_<TS>.jsonl
      -> ~/tg_evidence/overhead_baseline_results.json
  venv/bin/python3 tools/overhead_analysis.py --repl-latency
      -> ~/tg_evidence/repl_decision_latency.json
  add --test to write to /tmp instead (dry runs)

Method (fixed before any data exist):
  * rates come from consecutive samples within one block (raw cumulative counters):
      whole-VM CPU %     = 100 * d(busy jiffies) / d(total jiffies), busy = total - idle - iowait (all CPUs)
      one-core share     = whole-VM % * ncpu
      main.py CPU        = d(utime+stime)/CLK_TCK / d(wall)  -> % of one core; / ncpu -> % of VM
      container CPU      = d(usage_usec)/1e6 / d(wall)        -> % of one core
  * samples are autocorrelated, so CIs use BATCH MEANS: non-overlapping 5-min batches (30 intervals)
    within each block; 95% t-interval over a condition's batch means; B - A by Welch's t on batch means
  * decision latency = the "| NN.Nms" of main.py's per-agent decision log line, non-grace lines only,
    restricted to the B sampling windows (overhead run) or to [repl_cutoff, repl_end] (replication);
    median / p95 / p99 with numpy's default (linear) percentiles
  * H3 values are reported for both criteria and both denominators; no verdict is written here
"""
import argparse, glob, hashlib, json, os, re, sys, time
from datetime import datetime
import numpy as np
from scipy import stats

E = os.path.expanduser("~/tg_evidence/")
BATCH = 30                                   # intervals per batch (30 x 10 s = 5 min)
LAT = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) \|.*\[Cycle \d+\] agent_\d .*\| ([\d.]+)ms(\s+\[GRACE\])?\s*$")


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()


def write_new(path, doc):
    with open(path, "x") as f:               # never overwrite
        json.dump(doc, f, indent=1)
    print("written:", path)


def ci_mean(x):
    x = np.asarray(x, float)
    if len(x) < 2: return {"n_batches": int(len(x)), "mean": float(x.mean()) if len(x) else None, "ci95": None}
    h = stats.t.ppf(0.975, len(x) - 1) * x.std(ddof=1) / np.sqrt(len(x))
    return {"n_batches": int(len(x)), "mean": float(x.mean()), "ci95": [float(x.mean() - h), float(x.mean() + h)]}


def welch(b, a):
    b, a = np.asarray(b, float), np.asarray(a, float)
    if len(a) < 2 or len(b) < 2: return None
    vb, va = b.var(ddof=1) / len(b), a.var(ddof=1) / len(a)
    d, se = b.mean() - a.mean(), np.sqrt(vb + va)
    df = (vb + va) ** 2 / (vb ** 2 / (len(b) - 1) + va ** 2 / (len(a) - 1))
    h = stats.t.ppf(0.975, df) * se
    return {"diff": float(d), "ci95": [float(d - h), float(d + h)], "df": float(df)}


def latency(lines_iter, windows):
    v = []
    for ts_s, ms, grace in lines_iter:
        if grace: continue
        t = datetime.strptime(ts_s, "%Y-%m-%d %H:%M:%S.%f").timestamp()   # log uses local time (host tz)
        if any(a <= t <= b for a, b in windows): v.append(ms)
    if not v: return {"n": 0}
    p = np.percentile(v, [50, 95, 99])
    return {"n": len(v), "median_ms": float(p[0]), "p95_ms": float(p[1]), "p99_ms": float(p[2]), "max_ms": float(max(v))}


def parse_log(path):
    for line in open(path, errors="ignore"):
        m = LAT.match(line)
        if m: yield m.group(1), float(m.group(2)), bool(m.group(3))


# ---------------------------------------------------------------- overhead run
def overhead(inp, test):
    recs = [json.loads(l) for l in open(inp) if l.strip()]
    H = recs[0]; assert H.get("type") == "header" and H.get("tool") == "tools/overhead_sampler.py", "not a sampler file"
    ncpu, tck = H["ncpu"], H["clk_tck"]
    S = [r for r in recs if r["type"] == "sample"]
    blocks = {}
    for r in S: blocks.setdefault(r["block"], []).append(r)
    per_block, batches = {}, {}
    for blk, rs in blocks.items():
        cond = rs[0]["cond"]; iv = []
        for p, q in zip(rs, rs[1:]):
            dt = q["ts"] - p["ts"]
            dtot = sum(q["cpu"].values()) - sum(p["cpu"].values())
            didle = (q["cpu"]["idle"] + q["cpu"]["iowait"]) - (p["cpu"]["idle"] + p["cpu"]["iowait"])
            vm = 100.0 * (dtot - didle) / dtot if dtot > 0 else np.nan
            steal = 100.0 * (q["cpu"]["steal"] - p["cpu"]["steal"]) / dtot if dtot > 0 else np.nan
            mp = np.nan
            if p["main"].get("pid") and p["main"].get("pid") == q["main"].get("pid"):
                mp = 100.0 * ((q["main"]["utime"] + q["main"]["stime"]) - (p["main"]["utime"] + p["main"]["stime"])) / tck / dt
            ct = {c: (100.0 * (q["containers"][c] - p["containers"][c]) / 1e6 / dt
                      if q["containers"].get(c) is not None and p["containers"].get(c) is not None else np.nan)
                  for c in q["containers"]}
            iv.append({"vm": vm, "steal": steal, "main_core": mp, "ct": ct, "load1": float(q["loadavg"][0])})
        rss = [r["main"]["rss_kb"] for r in rs if r["main"].get("rss_kb")]
        per_block[blk] = {"cond": cond, "n_samples": len(rs), "n_intervals": len(iv),
                          "start_local": datetime.fromtimestamp(rs[0]["ts"]).strftime("%Y-%m-%d %H:%M:%S"),
                          "end_local": datetime.fromtimestamp(rs[-1]["ts"]).strftime("%Y-%m-%d %H:%M:%S"),
                          "vm_pct_mean": float(np.nanmean([i["vm"] for i in iv])) if iv else None,
                          "main_running_all_samples": all(r["main"].get("n_procs") == 1 for r in rs),
                          "main_running_no_samples": all(r["main"].get("n_procs") == 0 for r in rs),
                          "dashboard_running_any_sample": any(r["dashboard_running"] for r in rs),
                          "rss_kb": {"median": float(np.median(rss)), "max": int(max(rss))} if rss else None,
                          "window_ts": [rs[0]["ts"], rs[-1]["ts"]]}
        n_b = len(iv) // BATCH if not test else max(1, len(iv))        # test mode: one interval per "batch"
        size = BATCH if not test else 1
        for k in range(n_b):
            chunk = iv[k * size:(k + 1) * size]
            b = {"vm": np.nanmean([i["vm"] for i in chunk]), "steal": np.nanmean([i["steal"] for i in chunk]),
                 "main_core": np.nanmean([i["main_core"] for i in chunk]) if any(np.isfinite(i["main_core"]) for i in chunk) else np.nan,
                 "load1": np.nanmean([i["load1"] for i in chunk]),
                 "ct_sum": np.nanmean([np.nansum(list(i["ct"].values())) for i in chunk]),
                 **{"ct:" + c: np.nanmean([i["ct"][c] for i in chunk]) for c in chunk[0]["ct"]}}
            batches.setdefault(cond, []).append(b)

    def col(cond, key): return [b[key] for b in batches.get(cond, []) if np.isfinite(b[key])]
    conds = sorted(batches)
    res = {}
    for c in conds:
        vm = ci_mean(col(c, "vm"))
        res[c] = {"vm_cpu_pct": vm,
                  "vm_cpu_one_core_pct": {k: (v * ncpu if isinstance(v, float) else ([x * ncpu for x in v] if v else v))
                                          for k, v in vm.items() if k != "n_batches"},
                  "steal_pct": ci_mean(col(c, "steal")), "load1": ci_mean(col(c, "load1")),
                  "containers_sum_one_core_pct": ci_mean(col(c, "ct_sum")),
                  "containers_one_core_pct": {k[3:]: ci_mean(col(c, k)) for k in batches[c][0] if k.startswith("ct:")}}
        mc = col(c, "main_core")
        if mc:
            m = ci_mean(mc)
            res[c]["main_py_cpu_one_core_pct"] = m
            res[c]["main_py_cpu_vm_pct"] = {"mean": m["mean"] / ncpu, "ci95": [x / ncpu for x in m["ci95"]] if m["ci95"] else None}
    out = {"analysis": "P-H3 unprotected-baseline overhead (A = agents only, B = agents + TrustGuard)",
           "input": inp, "input_sha256": sha(inp), "script": "tools/overhead_analysis.py",
           "script_sha256": sha(__file__), "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "header": {k: H[k] for k in ("kernel", "uptime_s", "ncpu", "clk_tck", "health_gate", "preflight_gate", "plan", "created_local")},
           "method": __doc__.split("Method (fixed before any data exist):")[1].strip(),
           "blocks": per_block, "conditions": res}
    if "A" in res and "B" in res:
        d = welch(col("B", "vm"), col("A", "vm"))
        dc = welch(col("B", "ct_sum"), col("A", "ct_sum"))
        out["B_minus_A"] = {"vm_cpu_pct": d,
                            "one_core_pct": {"diff": d["diff"] * ncpu, "ci95": [x * ncpu for x in d["ci95"]]} if d else None,
                            "agent_containers_sum_one_core_pct": dc}
        mB = res["B"].get("main_py_cpu_one_core_pct", {}).get("mean")
        out["h3_values_no_verdict"] = {
            "prereg_final_round2_md_line20": "H3 supported if TrustGuard CPU <= 10% (denominators stated)",
            "main_py_cpu_share_vm_pct": mB / ncpu if mB is not None else None,
            "main_py_cpu_share_one_core_pct": mB,
            "ch1_wording": "<= 10% CPU overhead vs an unprotected baseline",
            "B_minus_A_vm_pct": d["diff"] if d else None, "B_minus_A_one_core_pct": d["diff"] * ncpu if d else None}
        win = [b["window_ts"] for b in per_block.values() if b["cond"] == "B"]
        ml = H["plan"].get("main_log")
        out["decision_latency_B_blocks"] = ({"log": ml, "log_sha256": sha(ml), **latency(parse_log(ml), win)}
                                            if ml and os.path.exists(ml) else {"error": f"main log not found: {ml}"})
    print(json.dumps({c: {"vm_cpu_pct": res[c]["vm_cpu_pct"], "main_core": res[c].get("main_py_cpu_one_core_pct")} for c in res}, indent=1))
    if "B_minus_A" in out: print("B - A:", json.dumps(out["B_minus_A"]["vm_cpu_pct"]), "| latency:", json.dumps(out["decision_latency_B_blocks"]))
    write_new("/tmp/overhead_test_results.json" if test else E + "overhead_baseline_results.json", out)


# ---------------------------------------------------------------- replication latency
def repl_latency(test):
    CUT, END = float(open(E + "repl_cutoff.txt").read()), float(open(E + "repl_end.txt").read())
    logs = sorted(glob.glob(E + "main_replication*.log"))
    allv, per = [], {}
    for p in logs:
        r = latency(parse_log(p), [(CUT, END)]); per[os.path.basename(p)] = {"sha256": sha(p), **r}
    allr = latency((x for p in logs for x in parse_log(p)), [(CUT, END)])
    doc = {"analysis": "decision latency of the replication run, from its own main.py logs",
           "window": {"repl_cutoff": CUT, "repl_end": END,
                      "local": [datetime.fromtimestamp(CUT).strftime("%Y-%m-%d %H:%M:%S"), datetime.fromtimestamp(END).strftime("%Y-%m-%d %H:%M:%S")]},
           "definition": "'| NN.Nms' of main.py's per-agent decision line; non-grace; timestamp in [repl_cutoff, repl_end]; numpy linear percentiles",
           "script": "tools/overhead_analysis.py --repl-latency", "script_sha256": sha(__file__),
           "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "per_log": per, "all": allr}
    print(json.dumps(allr), "| per log n:", {k: v["n"] for k, v in per.items()})
    write_new("/tmp/repl_decision_latency_test.json" if test else E + "repl_decision_latency.json", doc)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp"); ap.add_argument("--repl-latency", action="store_true"); ap.add_argument("--test", action="store_true")
    a = ap.parse_args()
    if a.repl_latency: repl_latency(a.test)
    elif a.inp: overhead(a.inp, a.test)
    else: sys.exit("give --in <jsonl> or --repl-latency")
