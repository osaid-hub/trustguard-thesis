"""Faithful offline comparison: replicate PolicyTranslator EXACTLY, replay each
config per agent per trial. Validate the full config reproduces the audit-log
number, then calibrate kernel/app to the same FPR and report TPR."""
import json, glob, pickle
from collections import defaultdict
cut=float(open("/home/trustguard/tg_evidence/compare_cutoff.txt").read())
DUP=DDN=0.05; TMIN=0.0; HOLD=10.0; BETA=0.6; TLO=0.35; ALPHA=0.4
B=pickle.load(open("layer2_trust/models/baseline_ifs.pkl","rb"))
def subaif(name,feat):
    m=B[name]; raw=m["model"].decision_function([[float(feat[c]) for c in m["cols"]]])[0]
    return min(max((m["tmax"]-raw)/max(m["tmax"]-m["tmin"],1e-9),0.0),1.0)

# join scores(full A_IF,D_LSTM) + features(raw) by (rid,agent,cycle)
feats={}
for l in open("logs/features.jsonl"):
    try:r=json.loads(l)
    except:continue
    if r.get("ts",0)<cut or r.get("in_grace"):continue
    feats[(r["reset_id"],r["agent_id"],r["cycle"])]=(r["ts"],r["features"])
sc={}
for l in open("logs/scores.jsonl"):
    try:r=json.loads(l)
    except:continue
    if r.get("in_grace"):continue
    sc[(r["reset_id"],r["agent_id"],r["cycle"])]=(r["A_IF"],r["D_LSTM"])

class Pol:
    def __init__(s,thi): s.thi=thi; s.tier="MONITOR"; s.ema=1.0; s.since={}
    def _sus(s,k,act,ts):
        if act:
            if s.since.get(k) is None: s.since[k]=ts
            return (ts-s.since[k])>=HOLD
        s.since[k]=None; return False
    def update(s,T,ts):
        s.ema=max(TMIN,BETA*s.ema+(1-BETA)*T)
        e_hi=s.ema<(s.thi-DDN); d_hi=s.ema>=(s.thi+DUP); e_lo=s.ema<(TLO-DDN); d_lo=s.ema>=(TLO+DUP)
        if s.tier=="MONITOR":
            if s._sus("bh",e_hi,ts): s.tier="THROTTLE"; s.since={}
        elif s.tier=="THROTTLE":
            if s._sus("ah",d_hi,ts): s.tier="MONITOR"; s.since={}
            elif s._sus("bl",e_lo,ts): s.tier="QUARANTINE"; s.since={}
        elif s.tier=="QUARANTINE":
            if s._sus("al",d_lo,ts): s.tier="THROTTLE"; s.since={}
        return s.tier

def Tval(cfg,rid,ag,cyc):
    key=(rid,ag,cyc)
    if key not in feats or key not in sc: return None
    ts,ft=feats[key]; aiff,dl=sc[key]
    if cfg=="full": return ts, ALPHA*(1-aiff)+(1-ALPHA)*(1-dl)
    if cfg=="kernel": return ts, 1-subaif("kernel",ft)
    if cfg=="app": return ts, 1-subaif("app",ft)

def agent_windows(cfg,rid,ag):
    rows=[]
    for (r,a,c) in feats:
        if r==rid and a==ag:
            v=Tval(cfg,r,a,c)
            if v: rows.append(v)
    rows.sort()
    return rows
def escalated(cfg,rid,ag,thi,since):
    p=Pol(thi)
    for ts,T in agent_windows(cfg,rid,ag):
        tier=p.update(T,ts)
        if (since is None or ts>=since) and tier!="MONITOR": return True
    return False

trials=[]
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    t=json.load(open(f))
    try:ts=int(t["trial_id"].split("_")[-1])
    except:continue
    if ts>=cut and t.get("valid"): trials.append(t)
atk=sorted([t for t in trials if not t.get("benign")],key=lambda t:t["scenario"]); ben=[t for t in trials if t.get("benign")]
def comp(t): 
    pa=t.get("per_agent_detection") or {t["target"]:{"infected_at_ns":t["t_inject"]*1e9}}
    return {a:d["infected_at_ns"]/1e9 for a,d in pa.items()}
def allag(rid): return {a for (r,a,c) in feats if r==rid}
def tpr_fpr(cfg,thi):
    tp=sum(any(escalated(cfg,t["reset_id"],a,thi,inf) for a,inf in comp(t).items()) for t in atk)
    fp=sum(any(escalated(cfg,t["reset_id"],a,thi,None) for a in allag(t["reset_id"])) for t in ben)
    return tp/len(atk), fp/len(ben)

tpr,fpr=tpr_fpr("full",0.77)
print(f"VALIDATE full @theta0.77: offline TPR={tpr:.2f} FPR={fpr:.2f}  (audit was 0.58/0.13)")
print("\ncalibrating kernel/app to FPR ~0.13...")
res={"full":(0.77,)+tpr_fpr("full",0.77)}
for cfg in ["kernel","app"]:
    best=None
    for thi in [i/100 for i in range(40,86,2)]:
        tp,fp=tpr_fpr(cfg,thi)
        if fp<=0.14 and (best is None or tp>best[1]): best=(thi,tp,fp)
    res[cfg]=best or (0,0,0)
print(f"\n{'config':>12} {'theta':>6} {'TPR':>6} {'FPR':>6}")
for c,lab in [("full","TrustGuard"),("kernel","AgentSight"),("app","app-only")]:
    th,tp,fp=res[c]; print(f"{lab:>12} {th:>6.2f} {tp:>6.2f} {fp:>6.2f}")
print(f"{'no-defence':>12} {'-':>6} {0.0:>6.2f} {0.0:>6.2f}")
