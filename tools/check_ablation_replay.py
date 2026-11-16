"""Why does the replay differ from the live ablation tiers? Replays each detector twice
(feature-log timestamps vs live baseline_tiers timestamps) and compares every window."""
import io, os, sys, json, contextlib
from collections import defaultdict
E = os.path.expanduser("~/tg_evidence/"); CUT = float(open(E + "phase7_final_cutoff.txt").read())
sys.argv = ["x", "--since", str(CUT), "--validate"]; ns = {"__name__": "replay"}
src = open("tools/replay_pilot.py").read().split("# ---------------------------------------------------------------- validate")[0]
with contextlib.redirect_stdout(io.StringIO()): exec(src, ns)
W, TS, CYC, mk = ns["W"], ns["TS"], ns["CYC"], ns["mk"]; rids = {r for r, _ in W}
LIVE = defaultdict(dict)
for l in open("logs/baseline_tiers.jsonl"):
    try: r = json.loads(l)
    except Exception: continue
    if r.get("reset_id") in rids and not r.get("in_grace"):
        LIVE[(r["reset_id"], r["agent_id"])][r["cycle"]] = (r["ts"], r["tier_kernel"], r["tier_app"], r["tier_full"])
FZ = {"full": ("quantile", 0.5, 3, 5, 0.91, 3), "kernel": ("minmax", 0.0, 0, 0, 0.62, 1), "app": ("minmax", 0.0, 2, 4, 0.55, 2)}
for d, (nm, al, k, n, th, col) in FZ.items():
    sr = ns["series"](d, nm, al)
    for mode in ("feature-log ts", "live ts"):
        agree = tot = 0; bad_keys = 0
        for key, vals in sr.items():
            L = LIVE.get(key, {}); p = mk(th, k, n); kbad = False
            for v, ts, c in zip(vals, TS[key], CYC[key]):
                t_use = L[c][0] if (mode == "live ts" and c in L) else ts
                tier, _ = p.update("x", float(v), float(t_use))
                if c in L:
                    tot += 1; ok = tier == L[c][col]; agree += ok; kbad |= not ok
            bad_keys += kbad
        print(f"{d:<6} {mode:<15} window agreement {agree}/{tot} ({100*agree/max(tot,1):.2f}%)  agent-trials with any mismatch: {bad_keys}/{len(sr)}")
dts = [b[0] - a for key in W for a, c in zip(TS[key], CYC[key]) if c in LIVE.get(key, {}) for b in [LIVE[key][c]]]
dts.sort(); print(f"live ts minus feature ts: median {dts[len(dts)//2]:.3f}s  p1 {dts[len(dts)//100]:.3f}s  p99 {dts[-len(dts)//100]:.3f}s")
