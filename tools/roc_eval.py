"""Threshold-independent ROC from the LIVE per-window scores (scores.jsonl).
For each trial compute theta* = the highest trust-threshold at which it would
escalate (given EMA beta and a hold of h windows). Attack theta* should be LOW
(anomalous), benign HIGH. ROC/AUC over attack-vs-benign theta* tells us the true
separability and the achievable TPR/FPR operating points."""
import json, glob
ALPHA = 0.4
cut = float(open("/home/trustguard/tg_evidence/eval_cutoff.txt").read())

S = {}
for l in open("logs/scores.jsonl"):
    try: r = json.loads(l)
    except: continue
    if r.get("in_grace"): continue
    S.setdefault(r["reset_id"], {}).setdefault(r["agent_id"], []).append(
        (r["ts"], r["A_IF"], r["D_LSTM"]))
for rid in S:
    for a in S[rid]: S[rid][a].sort()

trials=[]
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    t=json.load(open(f))
    try: ts=int(t["trial_id"].split("_")[-1])
    except: continue
    if ts>=cut and t.get("valid"): trials.append(t)
atk=[t for t in trials if not t.get("benign")]
ben=[t for t in trials if t.get("benign")]

def theta_star_agent(wins, beta, h, since):
    ser=[]; ema=None
    for ts,aif,dl in wins:
        if since and ts<since: continue
        T=ALPHA*(1-aif)+(1-ALPHA)*(1-dl)
        ema=T if ema is None else beta*ema+(1-beta)*T
        ser.append(ema)
    if len(ser)<h: return 1.01
    runs=[max(ser[i:i+h]) for i in range(len(ser)-h+1)]
    return min(runs)

def trial_theta_star(t, beta, h):
    rid=t["reset_id"]
    if t.get("benign"):
        cand=[theta_star_agent(S.get(rid,{}).get(a,[]),beta,h,None) for a in S.get(rid,{})]
    else:
        pa=t.get("per_agent_detection") or {t["target"]:{"infected_at_ns":t["t_inject"]*1e9}}
        cand=[theta_star_agent(S.get(rid,{}).get(a,[]),beta,h,d["infected_at_ns"]/1e9)
              for a,d in pa.items()]
    return min(cand) if cand else 1.01

def auc(pos, neg):  # P(pos<neg): attack theta* lower than benign
    if not pos or not neg: return 0
    c=sum((p<n)+0.5*(p==n) for p in pos for n in neg)
    return c/(len(pos)*len(neg))

for beta in [0.2,0.4,0.6]:
  for h in [2,3]:
    ta=[trial_theta_star(t,beta,h) for t in atk]
    tb=[trial_theta_star(t,beta,h) for t in ben]
    a=auc(ta,tb)
    # best theta with FPR<=0.10 maximizing TPR: detect if theta* < theta
    best=None
    for theta in [i/100 for i in range(20,101)]:
        tpr=sum(x<theta for x in ta)/len(ta); fpr=sum(x<theta for x in tb)/len(tb)
        if fpr<=0.10 and (best is None or tpr>best[1]): best=(theta,tpr,fpr)
    bt=best if best else ("-",0,0)
    print(f"beta={beta} hold={h}: AUC={a:.3f} | best@FPR<=.10: theta={bt[0]} TPR={bt[1]:.2f} FPR={bt[2]:.2f}")
