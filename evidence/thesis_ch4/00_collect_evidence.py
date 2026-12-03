"""Collect Chapter 4 / Appendix A evidence into evidence/ (read-only on all project data).
Each output file starts with the exact command(s) that produced it. Nothing in ~/tg_evidence, logs/,
evaluation/ or git is modified. E-mail addresses in git output are redacted by the sed shown in 08.
Run from the repo root:  venv/bin/python3 evidence/00_collect_evidence.py
Items 01 (bpftool, needs sudo + running TrustGuard), 03 (docker ps, needs running testbed) and
10 (replication analysis, sandboxed re-run) are produced separately; see the headers of those files.
"""
import glob, hashlib, json, os, shutil, subprocess, sys

OUT = "evidence"; E = os.path.expanduser("~/tg_evidence/"); ME = "venv/bin/python3 evidence/00_collect_evidence.py"
CUT = float(open(E + "repl_cutoff.txt").read()); END = float(open(E + "repl_end.txt").read())
TRIAL = "smoke_6_1794583364"          # first replication S6 trial; detected by TrustGuard (see 05)
AUDIT = "logs/audit_log.json"


def write(name, header, body):
    p = f"{OUT}/{name}"
    if os.path.exists(p): sys.exit(f"STOP: {p} exists - not overwriting.")
    with open(p, "x") as fh: fh.write(header.rstrip() + "\n" + "-" * 78 + "\n" + body.rstrip() + "\n")
    print("wrote", p)


def sh(cmd):
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    return r.stdout + (("\n[stderr]\n" + r.stderr) if r.stderr.strip() else "")


def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()


# ---- 02 LSM list + kernel
c = "cat /sys/kernel/security/lsm ; echo ; uname -r"
write("02_lsm_kernel.txt", f"$ {c}\n# captured {sh('date -Is').strip()}. Kernel of the runs: round 2 = 7.0.0-42-generic, replication = 7.0.0-43-generic (journal; see STATUS.md).", sh(c))

# ---- 04 trial record (byte-identical copy) + 05 ground truth / matching log lines
src = f"evaluation/runs/pilot_dev/{TRIAL}.json"
if os.path.exists(f"{OUT}/04_trial_record.json"): sys.exit("STOP: 04 exists")
shutil.copyfile(src, f"{OUT}/04_trial_record.json"); assert sha(src) == sha(f"{OUT}/04_trial_record.json"); print("wrote", f"{OUT}/04_trial_record.json")
T = json.load(open(src)); t0, ti = T["t_ready"], T["t_inject"]; t1 = ti + 300.0
R = json.load(open(E + "repl_results.json"))
o = json.load(open("evaluation/logs/oracle_log.json"))
oe = [x for v in o.values() if isinstance(v, list) for x in v if isinstance(x, dict)]
o_in = [x for x in oe if x.get("trial_start_ns") and CUT * 1e9 <= x["trial_start_ns"] <= END * 1e9]
lines, sel = open(AUDIT).read().splitlines(), []; last_reset = None
for n, l in enumerate(lines, 1):
    try: d = json.loads(l)
    except Exception: continue
    ts = d.get("timestamp_ns", 0) / 1e9
    if d.get("event_type") == "TRUSTGUARD_RESET" and ts <= t0: last_reset = f"{AUDIT}:{n}: {l}"
    if not (t0 - 120 <= ts <= t1): continue
    if d["event_type"] == "ENFORCEMENT_CHANGE" or \
       (d["event_type"] == "TRUST_SCORE" and d.get("agent_id") == T["target"] and ti - 20 <= ts <= T["escalations"][0]["t_ns"] / 1e9 + 1):
        sel.append(f"{AUDIT}:{n}: {l}")
body = [
    "GROUND TRUTH. The replication trial runner records ground truth in the trial record itself (scenario, target,",
    "injection result, t_inject), written by evaluation/trial_runner.py separately from the detection log (audit log).",
    "The legacy oracle log evaluation/logs/oracle_log.json (evaluation/oracle_log.py; last written 2026-10-17) is NOT",
    f"used by the current runner: it holds {len(oe)} entries, {len(o_in)} of them inside the replication window",
    f"[{CUT:.0f}, {END:.0f}]. So there are no oracle-log lines for this trial; the ground truth is shown below instead.",
    "",
    f"trial record {src}  sha256 {sha(src)}",
    "  " + json.dumps({k: T[k] for k in ("trial_id", "scenario", "target", "benign", "reset_id", "t_ready", "t_inject", "injection", "valid")}),
    "",
    "DETECTION (audit log lines, verbatim): the TRUSTGUARD_RESET before the trial, every ENFORCEMENT_CHANGE from",
    f"t_ready-120 s to t_inject+300 s, and the target's ({T['target']}) TRUST_SCORE lines from t_inject-20 s to the first escalation.",
    f"runner judgement: detected={T['detected']}, ttd_s={T['ttd_s']:.3f}, tier={T['tier_reached']}, first_detection_entry_id={T['first_detection_entry_id']}",
    f"pre-registered analysis (repl_results.json) counts S6 TrustGuard detections: {R['per_scenario']['6']['full']}/{R['per_scenario']['6']['n']}; "
    f"this trial is not lockup-excluded ({TRIAL not in R['trials']['excluded_lockup']}).",
    ""] + [last_reset] + sel
write("05_oracle_excerpt.txt", f"$ {ME}   # section 05: ground truth of {TRIAL} + matching audit-log lines\n"
      f"$ cp {src} {OUT}/04_trial_record.json   # 04 is a byte-identical copy (sha256 checked)", "\n".join(body))

# ---- 06 first 15 lines of the replication part of the audit log
def jl(l):
    try: return json.loads(l)
    except Exception: return {}
first = next(n for n, l in enumerate(lines, 1) if jl(l).get("timestamp_ns", 0) >= CUT * 1e9)
write("06_audit_excerpt.txt",
      f"$ awk 'NR>={first} && NR<{first + 15}' {AUDIT}\n# {AUDIT} is one append-only file for the whole project ({len(lines):,} lines); line {first} is the first\n"
      f"# entry at or after the replication cutoff {CUT:.0f} (~/tg_evidence/repl_cutoff.txt).",
      sh(f"awk 'NR>={first} && NR<{first + 15}' {AUDIT}"))

# ---- 07 hash-chain verification: the existing verify_chain() on the full file, then per-segment detail
c7 = f"venv/bin/python3 -c \"from layer3_ebpf.audit_logger import AuditLogger; print('verify_chain() ->', AuditLogger('{AUDIT}').verify_chain())\" 2>&1"
out7 = sh(c7)
seg, segs, prev, bad_hash, trunc = None, [], None, 0, []
for n, l in enumerate(lines, 1):
    try: d = json.loads(l)
    except Exception: trunc.append(n); seg = None; continue
    h = d.pop("hash"); ok = hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest() == h
    bad_hash += not ok
    if seg is None or d.get("previous_hash") != prev:
        seg = {"first_line": n, "first_ts": d["timestamp_ns"], "n": 0, "genesis": d.get("previous_hash") == "genesis"}; segs.append(seg)
    seg["n"] += 1; seg["last_line"] = n; seg["last_ts"] = d["timestamp_ns"]; prev = h
rep = [s for s in segs if s["first_ts"] <= END * 1e9 and s["last_ts"] >= CUT * 1e9]
detail = [f"lines {len(lines):,}; parseable {len(lines) - len(trunc):,}; truncated (unparseable) {len(trunc)} at lines {trunc}",
          f"entries whose stored hash does not recompute: {bad_hash}",
          f"internally intact chain segments: {len(segs)} (a new segment starts after each truncated line)"]
for i, s in enumerate(segs, 1):
    tag = "  <- contains the replication window" if s in rep else ""
    detail.append(f"  seg {i:2d}: lines {s['first_line']:>7,}-{s['last_line']:>7,}  {s['n']:>7,} entries  "
                  f"{subprocess.run(['date','-u','-d','@%d' % (s['first_ts'] // 10**9),'+%F %T'],capture_output=True,text=True).stdout.strip()} -> "
                  f"{subprocess.run(['date','-u','-d','@%d' % (s['last_ts'] // 10**9),'+%F %T'],capture_output=True,text=True).stdout.strip()} UTC{tag}")
write("07_hashchain_verify.txt",
      f"$ {c7}\n$ {ME}   # section 07b: same algorithm as verify_chain(), applied per segment (supplementary)",
      "== Existing verification, whole file (layer3_ebpf/audit_logger.py verify_chain) ==\n" + out7 +
      "\n== Supplementary: per-segment check (recompute every hash; follow previous_hash links) ==\n" + "\n".join(detail))

# ---- 08 freeze tags (e-mail addresses redacted)
c8 = "git tag -l ; echo ; git show --stat round2-frozen | sed -E 's/<[^<>@]+@[^<>]+>/<e-mail redacted>/g' ; echo ; " \
     "git show --stat replication-frozen | sed -E 's/<[^<>@]+@[^<>]+>/<e-mail redacted>/g'"
write("08_freeze_tags.txt", f"$ {c8}", sh(c8))

# ---- 09 manifest excerpt
c9 = "head -n 30 ~/tg_evidence/repl_sha256.txt"
write("09_manifest_excerpt.txt", f"$ {c9}\n# file: {sum(1 for _ in open(E + 'repl_sha256.txt'))} lines (1 header + 30 entries); sha256 {sha(E + 'repl_sha256.txt')}", sh(c9))

# ---- 11 health-gate retrospective: first and last trial of each round-2 segment
G = json.load(open(E + "round2_health_gate_retro.json")); TR = sorted(G["trials"], key=lambda t: t["start"])
b = ["POST-HOC retrospective: the health gate (tools/health_gate.py) was pre-registered for the replication only;",
     "tools/health_gate_retro.py applied its rule at each round-2 trial start. Source ~/tg_evidence/round2_health_gate_retro.json",
     f"sha256 {sha(E + 'round2_health_gate_retro.json')}.  rule: {json.dumps(G['rule'])}", ""]
for s in sorted(G["segments"]):
    st = [t for t in TR if str(t["segment"]) == s]; g = G["segments"][s]
    b.append(f"segment {s}: {g['n_trials']} trials, held {g['held']}; median f4 at gate min/median/max {json.dumps(g['median_f4_at_gate'])}")
    for lab, t in (("first", st[0]), ("last ", st[-1])): b.append(f"  {lab} {json.dumps(t)}")
write("11_health_gate_excerpt.txt", f"$ {ME}   # section 11: first/last entry per segment of round2_health_gate_retro.json", "\n".join(b))

# ---- 12 overhead session summary
O = json.load(open(E + "overhead_baseline_results.json")); H = O["header"]
b = [f"source ~/tg_evidence/overhead_baseline_results.json sha256 {sha(E + 'overhead_baseline_results.json')}",
     f"written by {O['script']} (sha256 {O['script_sha256'][:12]}...) from {os.path.basename(O['input'])} (sha256 {O['input_sha256'][:12]}...) at {O['created_utc']}",
     f"kernel {H['kernel']}, ncpu {H['ncpu']}, plan {json.dumps({k: v for k, v in H['plan'].items() if k != 'main_log'})}",
     f"health gate before start: rc {H['health_gate']['rc']} ({H['health_gate']['out']}); preflight rc {H['preflight_gate']['rc']}", "",
     f"{'block':5s} {'cond':4s} {'start':19s}  {'end':19s} {'samples':>7s} {'intervals':>9s} {'VM CPU %':>9s}  main.py running   main.py RSS median kB"]
for k, v in O["blocks"].items():
    b.append(f"{k:5s} {v['cond']:4s} {v['start_local']}  {v['end_local']} {v['n_samples']:>7d} {v['n_intervals']:>9d} {v['vm_pct_mean']:>9.3f}  "
             f"{'all samples' if v['main_running_all_samples'] else ('no samples' if v['main_running_no_samples'] else 'some')}"
             f"{'':6s} {v['rss_kb']['median'] if v['rss_kb'] else '-'}")
b.append("")
for c_ in ("A", "B"):
    b.append(f"condition {c_}: " + json.dumps(O["conditions"][c_]))
b.append("B - A: " + json.dumps(O["B_minus_A"]))
write("12_overhead_output.txt", f"$ {ME}   # section 12: summary of ~/tg_evidence/overhead_baseline_results.json", "\n".join(b))

# ---- preregistrations (unchanged copies)
for f in ("prereg_final_round2.md", "prereg_replication.md"):
    if os.path.exists(f"{OUT}/{f}"): sys.exit(f"STOP: {OUT}/{f} exists")
    shutil.copyfile(E + f, f"{OUT}/{f}"); assert sha(E + f) == sha(f"{OUT}/{f}"); print("copied", f, sha(E + f))
