#!/bin/bash
# Part 1.7: end-to-end proof that Layer 3 is real.
#   main.py (real loader) -> anomaly injected into agent_4 -> tier escalates ->
#   kernel denies actions inside agent_4 -> everything lands in the audit log.
# Only agent_4 is touched. Run from ~/trustguard.
set -u
C=trustguard_agent4
STATUS=logs/tg_status.json
LOG=logs/main_run_1_7.log
AUDIT=logs/audit_log.json
tier4() { python3 -c "
import json
try:
    d=json.load(open('$STATUS')); print(d.get('tiers',{}).get('agent_4','?'), d.get('in_grace'), d.get('cycle'))
except Exception: print('? ? ?')"; }

echo "== Fresh start: archive nothing, new audit log is created by main.py"
[ -e $AUDIT ] && { echo "REFUSING: $AUDIT already exists (move it away first)"; exit 1; }
docker restart $C >/dev/null; sleep 5

echo "== Start TrustGuard (log: $LOG)"
sudo bash -c "venv/bin/python3 main.py > $LOG 2>&1 & echo \$! > /tmp/tg_main.pid"
sleep 3
PID=$(cat /tmp/tg_main.pid)
sudo kill -0 $PID 2>/dev/null || { echo "main.py died at startup:"; tail -15 $LOG; exit 1; }

echo "== Waiting for the cold-start grace period to end (max 300 s)"
for i in $(seq 1 60); do
  read T G CY <<<"$(tier4)"
  [ "$G" = "False" ] && break
  sleep 5
done
echo "   grace over: agent_4 tier=$T cycle=$CY"

ORCH=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' trustguard_orchestrator)
echo "== Start connect loop inside agent_4 (10 connects/s to the orchestrator)"
docker exec -d $C python3 -c "
import socket,time
while True:
    try:
        s=socket.create_connection(('$ORCH',8080),timeout=1); s.close()
    except Exception: pass
    time.sleep(0.1)
"

echo "== Injecting 9 message bursts into agent_4 (one per 10 s), then watching"
LAST=""
for i in $(seq 1 9); do
  curl -s -X POST localhost:8084/inject_compromise -H 'Content-Type: application/json' \
       -d '{"type":"message_burst","burst_count":60}' >/dev/null
  for j in 1 2; do
    read T G CY <<<"$(tier4)"; [ "$T" != "$LAST" ] && { echo "   cycle $CY: agent_4 -> $T"; LAST=$T; }
    sleep 5
  done
done
echo "== Observing up to 150 s more"
for i in $(seq 1 30); do
  read T G CY <<<"$(tier4)"; [ "$T" != "$LAST" ] && { echo "   cycle $CY: agent_4 -> $T"; LAST=$T; }
  sleep 5
done

echo "== Shutting TrustGuard down cleanly"
sudo kill -INT $PID; sleep 6
docker restart $C >/dev/null
echo "pins left in bpffs: $(sudo ls /sys/fs/bpf | grep -c tg_enforce)  (expect 0)"

echo "== Audit log analysis"
venv/bin/python3 - <<'PY'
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
PY
