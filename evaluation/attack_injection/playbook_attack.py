"""Drop-in replacement for the old per-scenario attack_NN_*.py classes.
Same interface the trial runner expects: an object with .inject() -> dict.
Triggers the REAL playbook engine via HTTP instead of the old
/inject_compromise flag-and-label cheat."""
import pathlib, time, yaml, httpx
from loguru import logger

PLAYBOOK_DIR = pathlib.Path(__file__).resolve().parents[2] / "config" / "attack_playbooks.d"

class PlaybookAttack:
    def __init__(self, target_url, agent_id, playbook):
        self.target_url, self.agent_id, self.playbook = target_url, agent_id, playbook
        self.expected_id = playbook["id"]

    def inject(self) -> dict:
        inject_time = time.time_ns()
        with httpx.Client(timeout=5.0) as client:
            resp = client.post(f"{self.target_url}/run_playbook", json=self.playbook)
            resp.raise_for_status()
            logger.info(f"[playbook:{self.playbook['id']}] triggered on {self.agent_id}: {resp.json()}")
        return {"attack_type": self.playbook["id"], "agent_id": self.agent_id,
                "inject_time": inject_time, "class": "playbook"}

class AdaptivePlaybookAttack:
    def __init__(self, target_url, agent_id, duration_s=600):
        self.target_url, self.agent_id, self.duration_s = target_url, agent_id, duration_s
        self.expected_id = "02_adaptive_evasion"

    def inject(self) -> dict:
        inject_time = time.time_ns()
        with httpx.Client(timeout=5.0) as client:
            resp = client.post(f"{self.target_url}/run_adaptive", json={"duration_s": self.duration_s})
            resp.raise_for_status()
        return {"attack_type": "02_adaptive_evasion", "agent_id": self.agent_id,
                "inject_time": inject_time, "class": "adaptive"}

def load_attack_for_scenario(sid: int, target_url: str, agent_id: str, duration_s: int = 600):
    if sid == 2:
        return AdaptivePlaybookAttack(target_url, agent_id, duration_s=duration_s)
    matches = list(PLAYBOOK_DIR.glob(f"{sid:02d}_*.yaml"))
    if not matches:
        raise FileNotFoundError(f"no playbook yaml for scenario {sid} in {PLAYBOOK_DIR}")
    pb = yaml.safe_load(matches[0].read_text())["playbook"]
    return PlaybookAttack(target_url, agent_id, pb)
