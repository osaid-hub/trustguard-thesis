import json, glob, pathlib

cutoff = float(open("/home/trustguard/tg_evidence/pilot2_cutoff.txt").read().strip())
rows = []
for f in glob.glob("evaluation/runs/pilot_dev/*.json"):
    try:
        r = json.load(open(f))
    except Exception:
        continue
    try:
        ts = int(r.get("trial_id", "_0").split("_")[-1])
    except Exception:
        ts = 0
    if ts >= cutoff:
        rows.append(r)

attacks = sorted([r for r in rows if not r.get("benign") and r.get("scenario")],
                 key=lambda r: r["scenario"])
benign = [r for r in rows if r.get("benign")]

print(f"pilot2 trials: {len(rows)} (attack {len(attacks)}, benign {len(benign)})\n")
print(f"{'sc':>2} {'valid':5} {'det':3} {'ttd':>6} {'tier':10} {'FP':2} {'fp_agents':10} {'comp':9} {'ndet':6}")
for r in attacks:
    sc = r.get("scenario")
    if not r.get("valid"):
        print(f"{sc:>2} INVALID {[a.get('reason','') for a in r.get('invalid_attempts',[])][:1]}")
        continue
    det = "Y" if r.get("detected") else "-"
    ttd = f"{r['ttd_s']:.0f}" if r.get("ttd_s") is not None else "-"
    fp = "Y" if r.get("false_positive") else "-"
    fpa = ",".join(a.split("_")[-1] for a in (r.get("false_positive_agents") or []))
    comp = ",".join(a.split("_")[-1] for a in (r.get("compromised_agents") or []))
    ndet = f"{r.get('n_detected','?')}/{r.get('n_compromised','?')}"
    print(f"{sc:>2} {'T':5} {det:3} {ttd:>6} {r.get('tier_reached',''):10} {fp:2} {fpa:10} {comp:9} {ndet:6}")

ndet_a = sum(1 for r in attacks if r.get("valid") and r.get("detected"))
nval_a = sum(1 for r in attacks if r.get("valid"))
print(f"\nattack detection (target): {ndet_a}/{nval_a} valid trials")

print("\n--- benign control (false positives) ---")
fp_b = [r for r in benign if r.get("false_positive")]
print(f"benign: {len(benign)} | with FP escalation: {len(fp_b)}  (rate {len(fp_b)/max(len(benign),1):.0%})")
from collections import Counter
agg = Counter()
for r in benign:
    for a in (r.get("false_positive_agents") or []):
        agg[a] += 1
print("FP by agent:", dict(agg))
