"""Honest comparison on the frozen eval trials. Scores every window under each
config with the SAME frozen policy (ema_beta=0.2, theta_high=0.7, hold=2 win),
then computes per-scenario detection rate + aggregate TPR/FPR/F1.
  trustguard : A_IF(full, live) + D_LSTM fusion (alpha=0.4)   [cross-layer]
  agentsight : 1 - A_IF(kernel f4,f5,f6)        [kernel-only, no LSTM]
  app_only   : 1 - A_IF(app f1,f2,f3,f7,f8)     [BlockA2A / BlindGuard class]
  nodefence  : trust=1 always                   [ASR upper bound]
"""
import json, glob, pickle, numpy as np
from collections import defaultdict

ALPHA, THETA, BETA, HOLD_W = 0.4, 0.7, 0.2, 2
cut = float(open("/home/trustguard/tg_evidence/eval_cutoff.txt").read())
B = pickle.load(open("layer2_trust/models/baseline_ifs.pkl", "rb"))

def aif(name, feat):
    m = B[name]; raw = m["model"].decision_function([[feat[c] for c in m["cols"]]])[0]
    rng = max(m["tmax"]-m["tmin"], 1e-9)
    return min(max((m["tmax"]-raw)/rng, 0.0), 1.0)

# join features (raw) + scores (live A_IF/D_LSTM) by (reset_id, agent, cycle)
feats = {}
for l in open("logs/features.jsonl"):
    try: r = json.loads(l)
    except: continue
    if r.get("ts",0) < cut or r.get("in_grace"): continue
    feats[(r["reset_id"], r["agent_id"], r["cycle"])] = r["features"]
live = {}
for l in open("logs/scores.jsonl"):
    try: r = json.loads(l)
    except: continue
    if r.get("in_grace"): continue
    live[(r["reset_id"], r["agent_id"], r["cycle"])] = (r.get("ts"), r["A_IF"], r["D_LSTM"])

CONFIGS = ["trustguard","agentsight","app_only","nodefence"]
def trust(cfg, feat, aif_full, dl):
    if cfg=="nodefence": return 1.0
    if cfg=="trustguard": return ALPHA*(1-aif_full) + (1-ALPHA)*(1-dl)
    if cfg=="agentsight": return 1 - aif("kernel", feat)
    if cfg=="app_only":   return 1 - aif("app", feat)

def escalates(series):  # series of trust values in time order
    ema=None; below=0
    for T in series:
        ema = T if ema is None else BETA*ema + (1-BETA)*T
        below = below+1 if ema < THETA else 0
        if below >= HOLD_W: return True
    return False

# gather trials
trials=[]
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    t=json.load(open(f))
    try: ts=int(t["trial_id"].split("_")[-1])
    except: continue
    if ts>=cut and t.get("valid"): trials.append(t)
atk=[t for t in trials if not t.get("benign")]
ben=[t for t in trials if t.get("benign")]

def agent_series(cfg, rid, agent, since=None):
    rows=[]
    for (r,a,c),(ts,aifull,dl) in live.items():
        if r==rid and a==agent and (since is None or ts>=since):
            feat = feats.get((r,a,c))
            if feat is None: continue
            rows.append((ts, trust(cfg, feat, aifull, dl)))
    rows.sort()
    return [T for _,T in rows]

def detected(cfg, t):
    pa = t.get("per_agent_detection") or {t["target"]: {"infected_at_ns": t["t_inject"]*1e9}}
    for a,d in pa.items():
        if escalates(agent_series(cfg, t["reset_id"], a, d["infected_at_ns"]/1e9)):
            return True
    return False

def fp(cfg, t):
    agents={a for (r,a,c) in live if r==t["reset_id"]}
    return any(escalates(agent_series(cfg, t["reset_id"], a)) for a in agents)

print(f"configs scored on {len(atk)} attack + {len(ben)} benign trials\n")
hdr = "scenario  " + "  ".join(f"{c:>10}" for c in CONFIGS)
print(hdr); print("-"*len(hdr))
per_scn = {c: defaultdict(list) for c in CONFIGS}
for t in sorted(atk, key=lambda t:t["scenario"]):
    for c in CONFIGS: per_scn[c][t["scenario"]].append(detected(c,t))
for s in range(1,11):
    row=f"   {s:>2}     "
    for c in CONFIGS:
        d=per_scn[c][s]; row += f"  {sum(d)}/{len(d):>8}"
    print(row)
print("\n=== aggregate ===")
print(f"{'config':>12}  {'TPR':>6} {'FPR':>6} {'F1':>6}")
for c in CONFIGS:
    tp=sum(detected(c,t) for t in atk); fpn=sum(fp(c,t) for t in ben)
    tpr=tp/len(atk); fpr=fpn/len(ben) if ben else 0
    prec=tp/(tp+fpn) if (tp+fpn) else 0
    f1=2*prec*tpr/(prec+tpr) if (prec+tpr) else 0
    print(f"{c:>12}  {tpr:6.2f} {fpr:6.2f} {f1:6.2f}")
# cross-check: offline trustguard vs live 'detected' field
live_tp=sum(1 for t in atk if t.get("detected"))
print(f"\ncross-check: live TrustGuard TPR (from trial audit log) = {live_tp}/{len(atk)} = {live_tp/len(atk):.2f}")
