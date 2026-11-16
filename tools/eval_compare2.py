"""Fair comparison on the final-eval trials: each config calibrated to ~7% FPR
on the 15 benign trials, then TPR measured. Same sustained policy for all.
  trustguard : A_IF(all 8, live) + D_LSTM, alpha=0.4      [cross-layer]
  agentsight : 1 - A_IF(kernel f4,f5,f6)                  [kernel-only]
  app_only   : 1 - A_IF(app f1,f2,f3,f7,f8)               [BlockA2A/BlindGuard]
  nodefence  : trust=1                                    [upper bound]
"""
import json, glob, pickle
from collections import defaultdict
ALPHA, BETA = 0.4, 0.6
cut = float(open("/home/trustguard/tg_evidence/final_cutoff.txt").read())
B = pickle.load(open("layer2_trust/models/baseline_ifs.pkl","rb"))
def aif(name, feat):
    m=B[name]; raw=m["model"].decision_function([[feat[c] for c in m["cols"]]])[0]
    return min(max((m["tmax"]-raw)/max(m["tmax"]-m["tmin"],1e-9),0.0),1.0)

feats={}
for l in open("logs/features.jsonl"):
    try: r=json.loads(l)
    except: continue
    if r.get("ts",0)<cut or r.get("in_grace"): continue
    feats[(r["reset_id"],r["agent_id"],r["cycle"])]=r["features"]
live={}
for l in open("logs/scores.jsonl"):
    try: r=json.loads(l)
    except: continue
    if r.get("in_grace"): continue
    live[(r["reset_id"],r["agent_id"],r["cycle"])]=(r["ts"],r["A_IF"],r["D_LSTM"])

CFG=["trustguard","agentsight","app_only","nodefence"]
def Tval(cfg,feat,aiffull,dl):
    if cfg=="nodefence": return 1.0
    if cfg=="trustguard": return ALPHA*(1-aiffull)+(1-ALPHA)*(1-dl)
    if cfg=="agentsight": return 1-aif("kernel",feat)
    if cfg=="app_only":   return 1-aif("app",feat)

def series(cfg,rid,agent,since):
    rows=[]
    for (r,a,c),(ts,af,dl) in live.items():
        if r==rid and a==agent:
            ft=feats.get((r,a,c))
            if ft is None: continue
            rows.append((ts,Tval(cfg,ft,af,dl)))
    rows.sort()
    ema=1.0; ser=[]
    for ts,T in rows:
        ema=BETA*ema+(1-BETA)*T
        if since and ts<since: continue
        ser.append(ema)
    return ser
def tstar(cfg,t):
    rid=t["reset_id"]
    if t.get("benign"):
        cand=[series(cfg,rid,a,None) for a in {a for (r,a,c) in live if r==rid}]
    else:
        pa=t.get("per_agent_detection") or {t["target"]:{"infected_at_ns":t["t_inject"]*1e9}}
        cand=[series(cfg,rid,a,d["infected_at_ns"]/1e9) for a,d in pa.items()]
    vals=[min(max(s[i],s[i+1]) for i in range(len(s)-1)) for s in cand if len(s)>=2]
    return min(vals) if vals else 1.01

trials=[]
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    t=json.load(open(f))
    try: ts=int(t["trial_id"].split("_")[-1])
    except: continue
    if ts>=cut and t.get("valid"): trials.append(t)
atk=sorted([t for t in trials if not t.get("benign")],key=lambda t:t["scenario"])
ben=[t for t in trials if t.get("benign")]
print(f"final eval: {len(atk)} attack, {len(ben)} benign\n")

results={}
for cfg in CFG:
    ta={t["scenario"]:tstar(cfg,t) for t in atk} if False else None
    ta=[(t["scenario"],tstar(cfg,t)) for t in atk]
    tb=[tstar(cfg,t) for t in ben]
    # calibrate theta to ~1 benign FP (7%)
    sb=sorted(tb)
    theta = (sb[1]-1e-6) if len(sb)>1 else 0.0   # exactly 1 benign below -> FPR 1/15
    tpr=sum(x<theta for _,x in ta)/len(ta)
    fpr=sum(x<theta for x in tb)/len(tb)
    per=defaultdict(list)
    for s,x in ta: per[s].append(x<theta)
    results[cfg]=(theta,tpr,fpr,per)

print(f"{'scenario':>8} " + " ".join(f"{c:>11}" for c in CFG))
for s in range(1,11):
    print(f"{s:>8} " + " ".join(f"{sum(results[c][3][s])}/{len(results[c][3][s]):>9}" for c in CFG))
print("\n=== aggregate (each calibrated to ~7% FPR) ===")
print(f"{'config':>12} {'theta':>6} {'TPR':>6} {'FPR':>6}")
for c in CFG:
    th,tpr,fpr,_=results[c]
    print(f"{c:>12} {th:>6.3f} {tpr:>6.2f} {fpr:>6.2f}")
print(f"\ncross-check: live TrustGuard = 27/50 = 0.54 (offline trustguard should be close)")
