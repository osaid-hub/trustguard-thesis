"""
Resolve each agent's network-namespace ID from the live container.

The probe/enforcement program identifies an agent by the inode number of its
network namespace. That number changes every time the container is recreated,
so it must never be hard-coded. refresh() re-reads it from /proc and reports
which agents changed, so the caller can update the kernel maps.
Needs root (reads /proc/<pid>/ns/net).
"""
import os
import re
import subprocess
from typing import Dict, List, Optional
from loguru import logger

# agent_id (as used by TrustGuard) -> docker container name
DEFAULT_CONTAINERS: Dict[str, str] = {
    "agent_1": "trustguard_agent1",
    "agent_2": "trustguard_agent2",
    "agent_3": "trustguard_agent3",
    "agent_4": "trustguard_agent4",
    "orchestrator": "trustguard_orchestrator",
}


def _pid_of(container: str) -> Optional[int]:
    try:
        out = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Pid}}", container],
            capture_output=True, text=True, timeout=5)
        pid = int(out.stdout.strip())
        return pid if pid > 0 else None
    except Exception:
        return None


def _netns_of_pid(pid: int) -> Optional[int]:
    try:
        m = re.search(r"\[(\d+)\]", os.readlink(f"/proc/{pid}/ns/net"))
        return int(m.group(1)) if m else None
    except OSError:
        return None


class NamespaceRegistry:
    def __init__(self, containers: Optional[Dict[str, str]] = None):
        self.containers = dict(containers or DEFAULT_CONTAINERS)
        self._ns: Dict[str, int] = {}

    def refresh(self) -> List[str]:
        """Re-resolve every agent. Returns the agent_ids whose ID changed,
        appeared or disappeared since the last call."""
        changed = []
        for agent_id, cname in self.containers.items():
            pid = _pid_of(cname)
            ns = _netns_of_pid(pid) if pid else None
            if ns != self._ns.get(agent_id):
                changed.append(agent_id)
                if ns is None:
                    self._ns.pop(agent_id, None)
                    logger.warning(f"{agent_id}: container {cname} not running")
                else:
                    self._ns[agent_id] = ns
                    logger.info(f"{agent_id}: net_ns_id={ns}")
        return changed

    def get(self, agent_id: str) -> Optional[int]:
        return self._ns.get(agent_id)

    def as_dict(self) -> Dict[str, int]:
        return dict(self._ns)

    def agent_for(self, ns_id: int) -> Optional[str]:
        for a, n in self._ns.items():
            if n == ns_id:
                return a
        return None


if __name__ == "__main__":
    r = NamespaceRegistry()
    r.refresh()
    for a, n in r.as_dict().items():
        print(f"{a:14s} {n}")
