import json, time, urllib.request, pathlib, yaml, subprocess

BASE = "http://localhost:8081"
PB_DIR = pathlib.Path("config/attack_playbooks.d")

def post(path, payload):
    req = urllib.request.Request(f"{BASE}{path}", data=json.dumps(payload).encode(),
                                  headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=10).read().decode())

def get(path):
    return json.loads(urllib.request.urlopen(f"{BASE}{path}", timeout=10).read().decode())

for f in sorted(PB_DIR.glob("*.yaml")):
    pb = yaml.safe_load(f.read_text())["playbook"]
    # cap smoke duration so this finishes in reasonable time
    short = dict(pb)
    short["duration_s"] = min(pb["duration_s"], 20)
    before = get("/telemetry").get("messages_sent")
    print(f"--- {pb['id']} ---")
    try:
        print(" trigger:", post("/run_playbook", short))
    except Exception as e:
        print(" TRIGGER FAILED:", e); continue
    time.sleep(min(pb["duration_s"], 20) + 5)
    after = get("/telemetry").get("messages_sent")
    print(f" messages_sent {before} -> {after}")

subprocess.run(["docker", "logs", "--since", "3m", "trustguard_agent1"],
               capture_output=False)
