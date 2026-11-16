import json, glob
ALPHA, BETA = 0.4, 0.6
cut = float(open("/home/trustguard/tg_evidence/verify_cutoff.txt").read())
S={}
for l in open("logs/scores.jsonl"):
    try: r=json.loads(l)
    except: continue
    if r.get("in_grace"): continue
    S.setdefault(r["reset_id"],{}).setdefault(r["agent_id"],[]).append((r["ts"],r["A_IF"],r["D_LSTM"]))
for rid in S:
    for a in S[rid]: S[rid][a].sort()
trials=[]
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    t=json.load(open(f))
    try: ts=int(t["trial_id"].split("_")[-1])
    except: continue
    if ts>=cut and t.get("valid"): trials.append(t)
atk=[t for t in trials if not t.get("benign")]; ben=[t for t in trials if t.get("benign")]

def tstar(wins, since):
    ema=1.0; ser=[]
    for ts,aif,dl in wins:
        T=ALPHA*(1-aif)+(1-ALPHA)*(1-dl)
        ema=BETA*ema+(1-BETA)*T
        if since and ts<since: continue
        ser.append(ema)
    if len(ser)<2: return 1.01
    return min(max(ser[i],ser[i+1]) for i in range(len(ser)-1))  # 2-window sustain
def trial_ts(t):
    rid=t["reset_id"]
    if t.get("benign"):
        c=[tstar(S.get(rid,{}).get(a,[]),None) for a in S.get(rid,{})]
    else:
        pa=t.get("per_agent_detection") or {t["target"]:{"infected_at_ns":t["t_inject"]*1e9}}
        c=[tstar(S.get(rid,{}).get(a,[]),d["infected_at_ns"]/1e9) for a,d in pa.items()]
    return min(c) if c else 1.01
ta=[trial_ts(t) for t in atk]; tb=[trial_ts(t) for t in ben]
print(f"verify data: {len(atk)} attack, {len(ben)} benign")
print(f"{'eff_theta':>9} {'TPR':>6} {'FPR':>6}")
for th in [0.60,0.64,0.68,0.70,0.72,0.74,0.76,0.78,0.80,0.82,0.85]:
    tpr=sum(x<th for x in ta)/len(ta); fpr=sum(x<th for x in tb)/len(tb)
    print(f"{th:>9} {tpr:>6.2f} {fpr:>6.2f}")
