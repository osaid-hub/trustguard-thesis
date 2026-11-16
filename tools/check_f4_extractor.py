#!/usr/bin/env python3
"""Run logged windows through the REAL extractor and report f4 (healthy and with
synthetic unusual syscalls added). Should match variant B of replay_f4.py."""
import json, sys, numpy as np
sys.path.insert(0, ".")
from loguru import logger
logger.remove()
from layer2_trust.feature_extractor import FeatureExtractor
NB = int(sys.argv[1]) if len(sys.argv) > 1 else 30
rows = []
for l in open("logs/features.jsonl"):
    try:
        r = json.loads(l)
        if r.get("raw") and r["raw"].get("sys_counts"): rows.append(r)
    except Exception: pass
for agent in sorted({r["agent_id"] for r in rows}):
    R = [{int(k): v for k, v in r["raw"]["sys_counts"].items()} for r in rows if r["agent_id"] == agent]
    fe = FeatureExtractor(baseline_window=NB); fe.register_agent(agent)
    h, p = [], []
    for i, c in enumerate(R):
        fe.record_syscall_counts(agent, c)
        f = fe.extract(agent)
        if i >= NB:
            h.append(f[3])
            q = dict(c)
            for k, v in {59: 12, 101: 4, 42: 25}.items(): q[k] = q.get(k, 0) + v
            fe.record_syscall_counts(agent, q)
            p.append(fe.extract(agent)[3])
    h, p = np.array(h), np.array(p)
    print(f"{agent}: healthy mean={h.mean():.3f} >0.5={np.mean(h>0.5):.3f} | "
          f"perturbed mean={p.mean():.3f} >0.5={np.mean(p>0.5):.3f}  ({len(h)} windows)")
