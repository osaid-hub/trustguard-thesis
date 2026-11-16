import json, collections, sys
sys.path.insert(0, ".")
from layer3_ebpf.audit_logger import AuditLogger
rows = [json.loads(l) for l in open("logs/audit_log.json")]
cnt = collections.Counter(r["event_type"] for r in rows)
print("entries:", len(rows), dict(cnt))
changes = [r for r in rows if r["event_type"] == "ENFORCEMENT_CHANGE"]
for r in changes:
    print(f"  tier change {r['agent_id']}: {r['from_tier']} -> {r['to_tier']}  (T={r['T_score']})")
den = [r for r in rows if r["event_type"] == "KERNEL_DENIAL"]
per = collections.defaultdict(lambda: [0, 0, 0])
for r in den:
    d = r["details"]
    per[d["agent_id"]][0] += d["exec"]; per[d["agent_id"]][1] += d["connect"]; per[d["agent_id"]][2] += d["write"]
print("kernel denials per agent [exec, connect, write]:", dict(per))
esc = [r for r in changes if r["agent_id"] == "agent_4" and r["to_tier"] != "MONITOR"]
checks = []
def check(n, ok): checks.append(ok); print(("PASS  " if ok else "FAIL  ") + n)
check("agent_4 escalated above MONITOR", bool(esc))
check("kernel denials recorded for agent_4", per["agent_4"][1] > 0)
check("no kernel denials for any other agent", all(a == "agent_4" for a in per))
if esc and den:
    first_esc = min(r["timestamp_ns"] for r in esc)
    first_den = min(r["timestamp_ns"] for r in den if r["details"]["agent_id"] == "agent_4")
    check("first denial came AFTER the first escalation", first_den >= first_esc)
    print(f"  escalation -> first denial: {(first_den-first_esc)/1e9:.1f} s (includes the 1 s poll interval)")
check("audit hash chain verifies", AuditLogger("logs/audit_log.json").verify_chain())
print("\nRESULT:", "ALL PASS" if all(checks) else "FAILURES")
