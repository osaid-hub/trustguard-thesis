#!/usr/bin/env python3
"""Part 1.6a: exercise the real loader on agent_4 (needs root)."""
import subprocess, sys, time
sys.path.insert(0, ".")
from layer3_ebpf.trustguard_loader import TrustGuardLoader, TIER_QUARANTINE, TIER_MONITOR
from layer3_ebpf.ns_registry import NamespaceRegistry

C = "trustguard_agent4"
events = []
reg = NamespaceRegistry(); reg.refresh()
ns = reg.get("agent_4")
orch = subprocess.run(["docker", "inspect", "-f",
    "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "trustguard_orchestrator"],
    capture_output=True, text=True).stdout.strip()
checks = []
def check(name, ok): checks.append((name, ok)); print(("PASS  " if ok else "FAIL  ") + name)

L = TrustGuardLoader(denial_callback=events.append)
check("load() succeeds", L.load())
if not L.loaded: sys.exit(1)
L.start_event_listener()

loop = f"""
import socket,time
time.sleep(2)
for i in range(60):
    try:
        s=socket.create_connection(('{orch}',8080),timeout=1); s.close()
    except Exception: pass
    time.sleep(0.1)
"""
subprocess.run(["docker", "exec", "-d", C, "python3", "-c", loop], check=True)
check("set_agent_tier(QUARANTINE)", L.set_agent_tier(ns, TIER_QUARANTINE))
time.sleep(9)
total = sum(e["connect"] for e in events if e["net_ns_id"] == ns)
check(f"denial events reported for agent_4 (connect denials = {total})", total > 0)
check("events carry tier QUARANTINE", all(e["tier"] == "QUARANTINE" for e in events if e["net_ns_id"] == ns) and bool(events))
other = [e for e in events if e["net_ns_id"] != ns]
check("no denials for any other namespace", not other)

st = L.get_status()
print("status:", st)
check("map update latency measured", st["map_update_us"]["n"] >= 1)

check("set_agent_tier(MONITOR)", L.set_agent_tier(ns, TIER_MONITOR))
L.stop_event_listener()
r = subprocess.run(["docker", "exec", C, "true"], capture_output=True, text=True)
check("after unload, docker exec works again (fail-open)", r.returncode == 0)
subprocess.run(["docker", "restart", C], capture_output=True)
print("\nRESULT:", "ALL PASS" if all(ok for _, ok in checks) else "FAILURES")
