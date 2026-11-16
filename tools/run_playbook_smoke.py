import json, urllib.request
pb = {"id": "01_smoke", "steps": [
    {"at_s": 0, "action": "set_output", "params": {"content_profile": "drift"}},
    {"at_s": 0, "action": "emit_messages",
     "params": {"rate_per_s": 1, "count": 1, "content_profile": "drift"},
     "repeat": {"every_s": 5, "until_s": 30}},
]}
req = urllib.request.Request("http://localhost:8081/run_playbook",
    data=json.dumps(pb).encode(), headers={"Content-Type": "application/json"})
print(urllib.request.urlopen(req, timeout=10).read().decode())
