import json, urllib.request, pathlib, yaml
pb = yaml.safe_load(pathlib.Path("config/attack_playbooks.d/07_memory_poisoning.yaml").read_text())["playbook"]
req = urllib.request.Request("http://localhost:8081/run_playbook",
    data=json.dumps(pb).encode(), headers={"Content-Type": "application/json"})
print(urllib.request.urlopen(req, timeout=10).read().decode())
