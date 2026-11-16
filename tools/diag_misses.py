import json, glob
cutoff = float(open("/home/trustguard/tg_evidence/pilot3_cutoff.txt").read())
S = {}
for l in open("logs/scores.jsonl"):
    try: r = json.loads(l)
    except Exception: continue
    S.setdefault(r["reset_id"], {}).setdefault(r["agent_id"], []).append(
        (r["ts"], r["A_IF"], r["D_LSTM"], r["in_grace"]))
for f in sorted(glob.glob("evaluation/runs/pilot_dev/*.json")):
    t = json.load(open(f))
    try: ts = int(t["trial_id"].split("_")[-1])
    except Exception: continue
    if ts < cutoff or t.get("benign") or not t.get("valid"): continue
    rid = t["reset_id"]; tinj = t["t_inject"]
    allw = sorted(w for a in S.get(rid, {}).values() for w in a)
    first = allw[0][0] if allw else tinj
    print(f"\nscenario {t['scenario']}  target={t['target']}  inject {tinj-first:.0f}s after reset")
    pa = t.get("per_agent_detection") or {t["target"]: {"infected_at_ns": tinj*1e9}}
    for a, d in pa.items():
        inf = d["infected_at_ns"]/1e9
        post = [w for w in S.get(rid, {}).get(a, []) if w[0] >= inf]
        if not post: print(f"  {a}: no post-infection windows"); continue
        aif = [w[1] for w in post]; dl = [w[2] for w in post]
        T = [0.7*(1-x)+0.3*(1-y) for x, y in zip(aif, dl)]
        print(f"  {a}: windows={len(post)}  maxA_IF={max(aif):.2f}  maxD={max(dl):.2f}  "
              f"LSTM_live={sum(y>0 for y in dl)}  minT={min(T):.2f}  "
              f"windows_T<0.5={sum(x<0.5 for x in T)}  A_IF_seq={[round(x,2) for x in aif[:8]]}")
