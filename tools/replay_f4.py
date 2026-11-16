#!/usr/bin/env python3
"""Compare f4 (syscall deviation) variants on logged windows.
   cur  : current extractor method (share profile vs ONE mean profile, in-sample spread)
   A    : same, spread measured leave-one-out
   B    : nearest-neighbour novelty on share profiles (Jensen-Shannon)
   C    : nearest-neighbour novelty on log-count vectors (volume-aware, Euclidean)
Healthy = windows after the baseline. 'perturbed' = the same windows with extra
unusual syscalls added (execve x12, ptrace x4, connect x25).
Usage: replay_f4.py [baseline_windows]"""
import json, math, sys
import numpy as np

NB = int(sys.argv[1]) if len(sys.argv) > 1 else 30
FLOOR_JS, FLOOR_L2 = 0.02, 0.05
PERTURB = {59: 12, 101: 4, 42: 25}

def js(p, q):
    m = 0.5 * (p + q)
    def kl(a, b):
        k = a > 0
        return float(np.sum(a[k] * np.log2(a[k] / b[k])))
    return math.sqrt(max(0.0, 0.5 * kl(p, m) + 0.5 * kl(q, m)))

def zunit(v, mu, sd, floor):
    return float(min(max((v - mu) / (3.0 * max(sd, floor)), 0.0), 1.0))

rows = []
for l in open("logs/features.jsonl"):
    try:
        r = json.loads(l)
        if r.get("raw") and r["raw"].get("sys_counts"): rows.append(r)
    except Exception: pass
print("windows with syscall data:", len(rows), "| baseline windows:", NB)

def share(c, voc, idx):
    v = np.zeros(len(voc) + 1)
    for k, n in c.items(): v[idx.get(int(k), len(voc))] += n
    return v / v.sum()

def logv(c, voc, idx):
    v = np.zeros(len(voc) + 1)
    for k, n in c.items(): v[idx.get(int(k), len(voc))] += n
    return np.log1p(v)

for agent in sorted({r["agent_id"] for r in rows}):
    R = [r["raw"]["sys_counts"] for r in rows if r["agent_id"] == agent]
    base, test = R[:NB], R[NB:]
    if len(base) < NB or len(test) < 5:
        print(agent, "not enough windows"); continue
    voc = sorted({int(k) for c in base for k in c}); idx = {k: i for i, k in enumerate(voc)}
    Pb = np.array([share(c, voc, idx) for c in base]); Lb = np.array([logv(c, voc, idx) for c in base])
    n = len(base)
    # cur
    ref = Pb.mean(0); d_in = [js(p, ref) for p in Pb]; mu_c, sd_c = np.mean(d_in), np.std(d_in)
    # A
    d_loo = [js(Pb[i], np.delete(Pb, i, 0).mean(0)) for i in range(n)]; mu_a, sd_a = np.mean(d_loo), np.std(d_loo)
    # B
    DJ = np.array([[js(Pb[i], Pb[j]) for j in range(n)] for i in range(n)]); np.fill_diagonal(DJ, np.inf)
    rB = DJ.min(1); sdB = float(np.std(rB))
    # C
    DL = np.array([[np.linalg.norm(Lb[i] - Lb[j]) for j in range(n)] for i in range(n)]); np.fill_diagonal(DL, np.inf)
    rC = DL.min(1); sdC = float(np.std(rC))

    def scores(c):
        p, l = share(c, voc, idx), logv(c, voc, idx)
        cur = zunit(js(p, ref), mu_c, sd_c, FLOOR_JS)
        a = zunit(js(p, ref), mu_a, sd_a, FLOOR_JS)
        dj = np.array([js(p, q) for q in Pb]); j = int(dj.argmin())
        b = float(min(max(dj[j] - rB[j], 0) / (3 * max(sdB, FLOOR_JS)), 1.0))
        dl = np.linalg.norm(Lb - l, axis=1); j = int(dl.argmin())
        cc = float(min(max(dl[j] - rC[j], 0) / (3 * max(sdC, FLOOR_L2)), 1.0))
        return np.array([cur, a, b, cc])

    H = np.array([scores(c) for c in test])
    P = np.array([scores({**{str(k): v for k, v in c.items()},
                          **{str(k): c.get(str(k), 0) + v for k, v in PERTURB.items()}}) for c in test])
    print(f"\n{agent}: {len(test)} healthy windows scored")
    print(f"   {'variant':<8}{'healthy mean':>14}{'healthy >0.5':>14}{'perturbed mean':>16}{'perturbed >0.5':>16}")
    for i, name in enumerate(["cur", "A", "B", "C"]):
        print(f"   {name:<8}{H[:,i].mean():>14.3f}{np.mean(H[:,i]>0.5):>14.3f}"
              f"{P[:,i].mean():>16.3f}{np.mean(P[:,i]>0.5):>16.3f}")
