#!/usr/bin/env python3
"""Replay logs/features.jsonl through the CURRENT extractor's f3 and compare
with the f3 values that were logged live. Usage: replay_f3.py [baseline_windows]"""
import json, sys, numpy as np
sys.path.insert(0, ".")
from loguru import logger
logger.remove()
from layer2_trust.feature_extractor import FeatureExtractor, AgentTelemetry

nb = int(sys.argv[1]) if len(sys.argv) > 1 else 30
rows = []
for l in open("logs/features.jsonl"):
    try:
        r = json.loads(l)
        if r.get("raw") and "msgs" in r["raw"]:
            rows.append(r)
    except Exception:
        pass
print("windows with message data:", len(rows))
fe = FeatureExtractor(baseline_window=nb)
for agent in sorted({r["agent_id"] for r in rows}):
    R = [r for r in rows if r["agent_id"] == agent]
    base, rest = R[:nb], R[nb:]
    for r in base:
        if r["raw"]["msgs"]:
            fe._warm_docs[agent].append([m.lower() for m in r["raw"]["msgs"]])
    fe._fit_models(agent)
    new, old = [], []
    for r in rest:
        t = AgentTelemetry(agent); t.outputs = list(r["raw"]["msgs"])
        if t.outputs:
            new.append(fe._f3_content_anomaly_score(agent, t)); old.append(r["features"][2])
    new, old = np.array(new), np.array(old)
    if not len(new): print(agent, "no scored windows"); continue
    print(f"{agent}: scored {len(new)} windows after {nb}-window baseline")
    print(f"   logged f3 (live) : mean={old.mean():.3f} frac>0.5={np.mean(old>0.5):.3f} max={old.max():.2f}")
    print(f"   replay  f3 (new) : mean={new.mean():.3f} frac>0.5={np.mean(new>0.5):.3f} max={new.max():.2f}")
