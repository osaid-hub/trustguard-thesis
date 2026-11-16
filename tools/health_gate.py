"""Feature-health gate (pre-registered in prereg_replication.md): median f4 over the last 15 min <= 0.10.
Exit 0 = healthy, 1 = hold (reason printed)."""
import json, os, sys, time, statistics
P, WIN_S, THR, MIN_N = "logs/features.jsonl", 900, 0.10, 200
try:
    with open(P, "rb") as f:
        f.seek(max(0, os.path.getsize(P) - 6_000_000)); tail = f.read().decode(errors="ignore").splitlines()[1:]
except Exception as e: print(f"HEALTH HOLD: cannot read features log: {e}"); sys.exit(1)
now, v = time.time(), []
for l in tail:
    try: r = json.loads(l)
    except Exception: continue
    if not r.get("in_grace") and r.get("features") and len(r["features"]) == 8 and now - r["ts"] <= WIN_S: v.append(r["features"][3])
if len(v) < MIN_N: print(f"HEALTH HOLD {time.strftime('%H:%M:%S')}: only {len(v)} recent windows"); sys.exit(1)
m = statistics.median(v)
if m > THR: print(f"HEALTH HOLD {time.strftime('%H:%M:%S')}: median f4 {m:.3f} > {THR} over {len(v)} windows - reboot the host"); sys.exit(1)
print(f"health ok: median f4 {m:.3f} over {len(v)} windows"); sys.exit(0)
