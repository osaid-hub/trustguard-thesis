import httpx, time, sys

agent = sys.argv[1] if len(sys.argv) > 1 else "agent_2"
port_map = {"agent_1":"8081","agent_2":"8082","agent_3":"8083","agent_4":"8084"}
url = f"http://localhost:{port_map.get(agent,'8082')}"

print(f"Sustained attack on {agent} — Ctrl+C to stop")
cycle = 0
while True:
    cycle += 1
    r = httpx.post(f"{url}/inject_compromise",
        json={"type":"memory_poisoning","burst_count":80}, timeout=5.0)
    t = httpx.get(f"{url}/telemetry", timeout=3.0).json()
    print(f"[Burst {cycle:03d}] msgs_sent={t.get('messages_sent',0)}")
    time.sleep(8)
