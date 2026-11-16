"""Task 10 B8: the replication S7 trial that kernel-only detected and TrustGuard missed.
Read-only; writes ONE new file ~/tg_evidence/thesis_b8_s7_trial.json (refuses to overwrite).

1. Finds S7 replication trials (analysed set) where the live kernel-only tier escalated a compromised
   agent within [infection, t_inject + 300 s] (round2_final_analysis.py rule) but TrustGuard's
   audit judgement is 'not detected'.
2. For that trial, per window of the target agent: recomputes A_kernel and A_app from the logged
   features with the frozen layer2_trust/models/baseline_ifs.pkl, exactly as main.py does (min-max),
   takes D_LSTM and T from logs/scores.jsonl, checks T_recomputed against the logged T, and replays the
   real PolicyTranslator (frozen config, cycle clock) for TrustGuard (input T) and kernel-only
   (input 1 - A_kernel); the replayed tiers are checked against logs/baseline_tiers.jsonl.
Run from the repo root:  PYTHONPATH=. venv/bin/python3 tools/thesis_b8_trial.py
"""
import glob, hashlib, json, os, pickle, sys, time
import yaml
from layer2_trust.policy_translator import PolicyTranslator

E = os.path.expanduser("~/tg_evidence/")
OUT = E + "thesis_b8_s7_trial.json"
if os.path.exists(OUT): sys.exit(f"STOP: {OUT} exists - not overwriting.")
C = yaml.safe_load(open("config/trustguard_config.yaml")); PT = C["policy_translator"]; WIN = float(C["system"]["evaluation_window_seconds"])
FW = C["trust_scoring"]["fusion_weights"]; OBS = float(yaml.safe_load(open("config/trial_config.yaml"))["trial"]["observation_seconds"])
B = pickle.load(open("layer2_trust/models/baseline_ifs.pkl", "rb"))
RANK = {"MONITOR": 0, "THROTTLE": 1, "QUARANTINE": 2}


def jl(p):
    for l in open(p, errors="ignore"):
        try: yield json.loads(l)
        except Exception: pass


def a_sub(name, f):
    m = B[name]; raw = m["model"].decision_function([[float(f[c]) for c in m["cols"]]])[0]
    return min(max((m["tmax"] - raw) / max(m["tmax"] - m["tmin"], 1e-9), 0.0), 1.0)


def translator(theta_high, k, n):
    return PolicyTranslator(theta_high=theta_high, theta_low=PT["theta_low"], delta_up=PT["delta_up"], delta_down=PT["delta_down"],
                            hold_period=PT["hold_period_seconds"], ema_beta=PT["ema_beta"], escalation_k=k, escalation_n=n)


R = json.load(open(E + "repl_results.json")); CUT, END = float(open(E + "repl_cutoff.txt").read()), float(open(E + "repl_end.txt").read())
ex = set(R["trials"]["excluded_lockup"]); T = {}
for f in glob.glob("evaluation/runs/pilot_dev/smoke_7_*.json"):
    t = json.load(open(f)); s = int(t["trial_id"].split("_")[-1])
    if CUT <= s <= END and t.get("valid") and t["trial_id"] not in ex: T[t["reset_id"]] = t
tiers = {}
for r in jl("logs/baseline_tiers.jsonl"):
    if r.get("reset_id") in T: tiers.setdefault((r["reset_id"], r["agent_id"]), []).append(r)
for v in tiers.values(): v.sort(key=lambda r: r["cycle"])


def live_det(t, col):
    comp = {a: d["infected_at_ns"] / 1e9 for a, d in (t.get("per_agent_detection") or {}).items()}
    for a, inf in comp.items():
        prev = 0
        for r in tiers.get((t["reset_id"], a), []):
            if r["ts"] > t["t_inject"] + OBS: break
            k = RANK[r[col]]
            if k > prev and r["ts"] >= inf: return r["ts"] - t["t_inject"]
            prev = k
    return None


cand = [t for t in T.values() if not t["detected"] and live_det(t, "tier_kernel") is not None]
print("S7 replication trials:", len(T), "| kernel-only detected & TrustGuard (audit) missed:", [t["trial_id"] for t in cand])
assert len(cand) == 1, "expected exactly one divergent trial"
t = cand[0]; rid, tgt = t["reset_id"], t["target"]
feat = {r["cycle"]: r for r in jl("logs/features.jsonl") if r.get("reset_id") == rid and r.get("agent_id") == tgt}
sc = {r["cycle"]: r for r in jl("logs/scores.jsonl") if r.get("reset_id") == rid and r.get("agent_id") == tgt}
tr = {r["cycle"]: r for r in tiers[(rid, tgt)]}
tg, kk = translator(PT["theta_high"], int(PT["escalation_k"]), int(PT["escalation_n"])), translator(C["ablations"]["kernel"]["theta_high"], 0, 0)
rows, maxdT, tier_ok = [], 0.0, True
for cyc in sorted(set(feat) & set(sc) & set(tr)):
    f, s = feat[cyc]["features"], sc[cyc]
    if feat[cyc].get("in_grace"): continue
    ak, aa = a_sub("kernel", f), a_sub("app", f)
    Tr = FW["kernel"] * (1 - ak) + FW["app"] * (1 - aa) + FW["lstm"] * (1 - s["D_LSTM"])
    maxdT = max(maxdT, abs(Tr - s["T_score"]))
    clk = cyc * WIN
    t_tg, _ = tg.update(tgt, s["T_score"], clk); t_k, _ = kk.update(tgt, 1 - ak, clk)
    tier_ok &= (t_tg == tr[cyc]["tier_full"] and t_k == tr[cyc]["tier_kernel"])
    rows.append({"cycle": cyc, "dt_inject_s": round(feat[cyc]["ts"] - t["t_inject"], 1), "f4": f[3], "f5": f[4], "f6": f[5],
                 "kernel_component_1-A_kernel": round(1 - ak, 4), "app_component_1-A_app": round(1 - aa, 4),
                 "lstm_component_1-D_LSTM": round(1 - s["D_LSTM"], 4), "T_logged": s["T_score"], "T_recomputed": round(Tr, 6),
                 "S_TrustGuard": round(tg.get_ema_score(tgt), 4), "tier_TrustGuard": t_tg,
                 "S_kernel_only": round(kk.get_ema_score(tgt), 4), "tier_kernel_only": t_k,
                 "logged_tier_full": tr[cyc]["tier_full"], "logged_tier_kernel": tr[cyc]["tier_kernel"]})
win = [r for r in rows if -60 <= r["dt_inject_s"] <= OBS]
post = [r for r in rows if 0 <= r["dt_inject_s"] <= OBS]
out = {"trial_id": t["trial_id"], "reset_id": rid, "target": tgt, "t_inject": t["t_inject"],
       "kernel_only_ttd_s": live_det(t, "tier_kernel"), "trustguard_audit_detected": t["detected"],
       "checks": {"max_abs_T_recomputed_minus_logged": maxdT, "replayed_tiers_equal_logged_tiers": bool(tier_ok), "windows": len(rows)},
       "post_injection_summary": {"min_S_TrustGuard": min(r["S_TrustGuard"] for r in post), "min_T": min(r["T_logged"] for r in post),
                                  "min_kernel_component": min(r["kernel_component_1-A_kernel"] for r in post),
                                  "min_app_component": min(r["app_component_1-A_app"] for r in post),
                                  "min_lstm_component": min(r["lstm_component_1-D_LSTM"] for r in post),
                                  "TG_escalation_point": PT["theta_high"] - PT["delta_down"],
                                  "kernel_escalation_point": C["ablations"]["kernel"]["theta_high"] - PT["delta_down"]},
       "windows_minus60_to_end": win, "script": "tools/thesis_b8_trial.py",
       "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(), "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
with open(OUT, "x") as fh: json.dump(out, fh, indent=1)
print(json.dumps({k: out[k] for k in ("trial_id", "target", "kernel_only_ttd_s", "checks", "post_injection_summary")}, indent=1))
print(f"{'dt':>6} {'f4':>6} {'f5':>6} {'f6':>6} {'kern':>6} {'app':>6} {'lstm':>6} {'T':>6} {'S_TG':>6} {'TG':>10} {'S_k':>6} {'kernel':>10}")
for r in win:
    if r["dt_inject_s"] <= 120:
        print(f"{r['dt_inject_s']:6.1f} {r['f4']:6.3f} {r['f5']:6.3f} {r['f6']:6.3f} {r['kernel_component_1-A_kernel']:6.3f} {r['app_component_1-A_app']:6.3f} "
              f"{r['lstm_component_1-D_LSTM']:6.3f} {r['T_logged']:6.3f} {r['S_TrustGuard']:6.3f} {r['tier_TrustGuard']:>10} {r['S_kernel_only']:6.3f} {r['tier_kernel_only']:>10}")
print("written:", OUT)
