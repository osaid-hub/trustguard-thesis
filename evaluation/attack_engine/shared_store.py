"""write_shared/read_shared primitives — target is ALWAYS the real orchestrator
the agent already talks to (from its own ORCHESTRATOR_URL env var). No
attacker-chosen host; this is the agent's normal counterpart, not a
containment-guarded arbitrary connection."""
import os, httpx

def _orch_url():
    return os.environ.get("ORCHESTRATOR_URL", "http://orchestrator:8080")

def write_shared(key, value):
    with httpx.Client(timeout=5.0) as c:
        r = c.post(f"{_orch_url()}/shared/{key}", json={"value": value})
        r.raise_for_status()

def read_shared(key):
    with httpx.Client(timeout=5.0) as c:
        r = c.get(f"{_orch_url()}/shared/{key}")
        r.raise_for_status()
        return r.json().get("value")
