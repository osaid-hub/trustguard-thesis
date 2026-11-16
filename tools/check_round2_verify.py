"""Round-2 live/replay equivalence on the verification trials (not used for tuning).
Window-level: live tiers (baseline_tiers.jsonl) vs replay of the round-2 config.
Trial-level: live judgement vs replay judgement, all three detectors."""
import os, sys, json, numpy as np
from collections import defaultdict
sys.path.insert(0, "tools")
import dev_round2 as R                      # loads the replay (all valid trials since the pilot)
E = R.E; VC = float(open(E + "round2_verify_cutoff.txt").read()); VE = float(open(E + "round2_verify_end.txt").read())
VA, VB = R.part(R.ns["ATK"], VC, VE + 1), R.part(R.ns["BEN"], VC, VE + 1)
print(f"verification trials: {len(VA)} attack / {len(VB)} benign (expect 10 / 20)")
DET = {"full": ("C2", "minmax", (0.2, 0.2, 0.6), (2, 3), 0.80), "kernel": ("C4", "minmax", (), (0, 0), 0.58), "app": ("C5", "minmax", (), (0, 0), 0.54)}
rids = {t["reset_id"] for t in VA + VB}; LIVE = defaultdict(dict)
for l in open("logs/baseline_tiers.jsonl"):
    try: r = json.loads(l)
    except Exception: continue
    if r.get("reset_id") in rids and not r.get("in_grace"):
        LIVE[(r["reset_id"], r["agent_id"])][r["cycle"]] = r
for d, (c, nm, p, (k, n), th) in DET.items():
    sr = R.series(c, nm, p); agree = tot = 0; bad = set()
    for key in [kk for kk in sr if kk[0] in rids]:
        pol = R.mk(th, k, n); L = LIVE.get(key, {})
        for v, cyc, pt in zip(sr[key], R.CYC[key], R.PTS[key]):
            tier, _ = pol.update("x", float(v), float(pt))
            if cyc in L:
                tot += 1; ok = tier == L[cyc][f"tier_{d}"]; agree += ok
                if not ok: bad.add(key)
    MA, MB = R.outcomes(sr, (k, n), VA, VB, np.array([th]))
    def live_judge(col):
        def first(key, lo, hi):
            prev = 0
            for cyc in sorted(LIVE.get(key, {})):
                rr = LIVE[key][cyc]
                if rr["ts"] > hi: break
                rk = R.RANK[rr[col]]
                if rk > prev and rr["ts"] >= lo: return True
                prev = rk
            return False
        la = [any(first((t["reset_id"], ag), inf, t["t_inject"] + R.OBS) for ag, inf in R.comp(t).items()) for t in VA]
        lb = [any(first((t["reset_id"], ag), t["t_ready"], t["t_ready"] + R.OBS) for ag in R.AGOF[t["reset_id"]]) for t in VB]
        return np.array(la), np.array(lb)
    la, lb = live_judge(f"tier_{d}")
    print(f"{d:<6} window agreement {agree}/{tot} ({100*agree/max(tot,1):.2f}%), agent-trials with a mismatch {len(bad)} | "
          f"trial agreement attack {int((MA[0]==la).sum())}/{len(VA)}, benign {int((MB[0]==lb).sum())}/{len(VB)} | "
          f"live TP {int(la.sum())}/{len(VA)} FP {int(lb.sum())}/{len(VB)}")
aud_a = np.array([bool(t["detected"]) for t in VA]); aud_b = np.array([bool(t["false_positive"]) for t in VB])
print(f"TrustGuard audit-log judgement: TP {int(aud_a.sum())}/{len(VA)} FP {int(aud_b.sum())}/{len(VB)} (should equal live tiers above)")
