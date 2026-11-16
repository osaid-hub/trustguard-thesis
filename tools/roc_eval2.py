import json, glob
ALPHA = 0.4
cut = float(open("/home/trustguard/tg_evidence/eval_cutoff.txt").read())
S = {}
for l in open("logs/scores.jsonl"):
    try: r = json.loads(l)
    except: continue
    if r.get("in_grace"): continue
    S.setdefault(r["reset_id"], {}).setdefault(r["agent_id"], []).append((r["ts"], r["A_IF"], r["D_LSTM"]))
for rid in S:
    for a in S[rid]: S[rid][a].sort()
trials=[]
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    t=json.load(open(f))
    try: ts=int(t["trial_id"].split("_")[-1])
    except: continue
    if ts>=cut and t.get("valid"): trials.append(t)
atk=[t for t in trials if not t.get("benign")]; ben=[t for t in trials if t.get("benign")]
DWELL=2  # hold_period 20s / 10s window
def min_smoothed(wins, beta, since):
    ema=None; vals=[]
    for i,(ts,aif,dl) in enumerate(wins):
        T=ALPHA*(1-aif)+(1-ALPHA)*(1-dl)
        ema=T if ema is None else beta*ema+(1-beta)*T
        if since and ts<since: continue
        vals.append(ema)
    return min(vals[DWELL:]) if len(vals)>DWELL else 1.01
def tstar(t, beta):
    rid=t["reset_id"]
    if t.get("benign"):
        c=[min_smoothed(S.get(rid,{}).get(a,[]),beta,None) for a in S.get(rid,{})]
    else:
        pa=t.get("per_agent_detection") or {t["target"]:{"infected_at_ns":t["t_inject"]*1e9}}
        c=[min_smoothed(S.get(rid,{}).get(a,[]),beta,d["infected_at_ns"]/1e9) for a,d in pa.items()]
    return min(c) if c else 1.01
def auc(pos,neg): return sum((p<n)+0.5*(p==n) for p in pos for n in neg)/(len(pos)*len(neg)) if pos and neg else 0
for beta in [0.4,0.5,0.6,0.7,0.8]:
    ta=[tstar(t,beta) for t in atk]; tb=[tstar(t,beta) for t in ben]
    a=auc(ta,tb); best=None
    for th in [i/100 for i in range(20,101)]:
        tpr=sum(x<th for x in ta)/len(ta); fpr=sum(x<th for x in tb)/len(tb)
        if fpr<=0.10 and (best is None or tpr>best[1]): best=(th,tpr,fpr)
    bt=best or ("-",0,0)
    print(f"beta={beta}: AUC={a:.3f} | best@FPR<=.10: eff_theta={bt[0]} TPR={bt[1]:.2f} FPR={bt[2]:.2f}")
