#!/usr/bin/env python3
"""Per-agent feature statistics from logs/features.jsonl, split by phase."""
import json, sys, numpy as np
NAMES = ["f1_msg_freq", "f2_resp_cv", "f3_content", "f4_syscall", "f5_network",
         "f6_files", "f7_failrate", "f8_timing"]
rows = []
for l in open("logs/features.jsonl"):
    try: rows.append(json.loads(l))
    except Exception: pass
print("windows logged:", len(rows))
for agent in sorted({r["agent_id"] for r in rows}):
    R = [r for r in rows if r["agent_id"] == agent]
    for label, sel in (("warm-up (first 30)", R[:30]), ("windows 31-40 (before enforcement bites)", R[30:40])):
        if not sel: continue
        X = np.array([r["features"] for r in sel])
        print(f"\n{agent} {label}: n={len(sel)}")
        for i, n in enumerate(NAMES):
            print(f"  {n:<12} mean={X[:,i].mean():.3f}  max={X[:,i].max():.3f}  "
                  f"nonzero={int((X[:,i]>0).sum())}/{len(sel)}")
