#!/usr/bin/env python3
"""Show the raw material behind high feature values in logs/features.jsonl."""
import json, sys, statistics as st
rows = []
for l in open("logs/features.jsonl"):
    try:
        r = json.loads(l)
        if r.get("raw"): rows.append(r)
    except Exception: pass
print("windows with raw data:", len(rows))
def med(key): return st.median(r["raw"][key] for r in rows)
print("MEDIAN window: n_out=%s n_chars=%s n_tasks=%s bytes_sent=%s bytes_recv=%s" % (
      med("n_out"), med("n_chars"), med("n_tasks"), med("bytes_sent"), med("bytes_recv")))
for idx, name in ((2, "f3_content"), (4, "f5_network")):
    hi = [r for r in rows if r["features"][idx] > 0.5]
    print(f"\n{name} > 0.5: {len(hi)} windows")
    for r in hi[:8]:
        w = r["raw"]
        print(f"  {r['agent_id']} cycle {r['cycle']} {name}={r['features'][idx]:.2f} "
              f"n_out={w['n_out']} n_chars={w['n_chars']} n_tasks={w['n_tasks']} "
              f"sent={w['bytes_sent']} recv={w['bytes_recv']}")
        if idx == 2: print("     msgs:", " || ".join(w["msgs"])[:200].replace("\n", " | "))
