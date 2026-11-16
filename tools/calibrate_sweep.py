import json, glob, statistics as st
WIN = 10.0
cutoff = float(open("/home/trustguard/tg_evidence/pilot4_cutoff.txt").read())

scores = {}
for l in open("logs/scores.jsonl"):
    try: r = json.loads(l)
    except Exception: continue
    if r.get("in_grace"): continue
    scores.setdefault(r["reset_id"], {}).setdefault(r["agent_id"], []).append(
        (r["ts"], r["A_IF"], r["D_LSTM"]))
for rid in scores:
    for a in scores[rid]: scores[rid][a].sort()

trials = []
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    try: t = json.load(open(f))
    except Exception: continue
    try: ts = int(t.get("trial_id","_0").split("_")[-1])
    except Exception: ts = 0
    if ts >= cutoff and t.get("valid") and t.get("reset_id") in scores:
        trials.append(t)
atk = sorted([t for t in trials if not t.get("benign")], key=lambda t:t["scenario"])
ben = [t for t in trials if t.get("benign")]
print(f"trials: {len(atk)} attack, {len(ben)} benign")

def esc_ts(wins, alpha, theta, beta, hold_w):
    ema=None; below=0
    for ts,aif,dl in wins:
        T=alpha*(1-aif)+(1-alpha)*(1-dl)
        ema=T if ema is None else beta*ema+(1-beta)*T
        below=below+1 if ema<theta else 0
        if below>=hold_w: return ts
    return None

def compromised(t):
    # {agent: infection_ts_seconds}
    pa = t.get("per_agent_detection")
    if pa:
        return {a: d["infected_at_ns"]/1e9 for a,d in pa.items()}
    return {t["target"]: t["t_inject"]}

def evaluate(alpha, theta, beta, hold_s, detail=False):
    hold_w=max(1,round(hold_s/WIN))
    tp=0; per={}
    for t in atk:
        hit=False
        for a,inf in compromised(t).items():
            e=esc_ts(scores[t["reset_id"]].get(a,[]), alpha,theta,beta,hold_w)
            if e is not None and e>=inf: hit=True; break
        tp+=hit; per[t["scenario"]]="Y" if hit else "-"
    fp=0
    for t in ben:
        if any(esc_ts(w,alpha,theta,beta,hold_w) is not None for w in scores[t["reset_id"]].values()):
            fp+=1
    tpr=tp/len(atk); fpr=fp/len(ben) if ben else 0
    prec=tp/(tp+fp) if (tp+fp) else 0
    f1=2*prec*tpr/(prec+tpr) if (prec+tpr) else 0
    return (tpr,fpr,f1,per) if detail else (tpr,fpr,f1)

grid=[]
for alpha in [0.3,0.4,0.5,0.6,0.7,0.8]:
  for theta in [0.45,0.50,0.55,0.60,0.65,0.70,0.75]:
    for beta in [0.0,0.1,0.2,0.3,0.4,0.5]:
      for hold in [10,20,30]:
        tpr,fpr,f1=evaluate(alpha,theta,beta,hold)
        grid.append((f1,tpr,fpr,alpha,theta,beta,hold))
viable=[g for g in grid if g[2]<=0.10]
viable.sort(key=lambda g:(-g[0],-g[1]))
print("\n=== top operating points (FPR<=0.10) ===")
print(f"{'F1':>5} {'TPR':>5} {'FPR':>5} | alpha theta beta hold")
for g in viable[:10]:
    print(f"{g[0]:.3f} {g[1]:.3f} {g[2]:.3f} |  {g[3]} {g[4]} {g[5]} {g[6]}")
if viable:
    b=viable[0]
    tpr,fpr,f1,per=evaluate(b[3],b[4],b[5],b[6],detail=True)
    print(f"\nbest point per-scenario (a{b[3]} th{b[4]} b{b[5]} h{b[6]}):")
    for s in range(1,11): print(f"  scenario {s}: {per.get(s,'?')}")
# also a looser FPR<=0.20 view
v2=[g for g in grid if g[2]<=0.20]; v2.sort(key=lambda g:(-g[1],-g[0]))
print("\n=== max TPR at FPR<=0.20 ===")
for g in v2[:5]:
    print(f"TPR {g[1]:.3f} FPR {g[2]:.3f} F1 {g[0]:.3f} | a{g[3]} th{g[4]} b{g[5]} h{g[6]}")
