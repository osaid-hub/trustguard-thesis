"""
TrustGuard host-side container telemetry (Phase 3.4)

Reads per-container network byte counters from the host: /proc/<pid>/net/dev
shows the counters of the network namespace of any process in it. We use the
container's init PID (docker inspect) and sum all non-loopback interfaces.
Read-only; needs root (same as the rest of TrustGuard on the VM).

    nc = ContainerNetCounters({"agent_1": "<container name>", ...})
    deltas = nc.poll()   # {agent_id: (bytes_sent, bytes_received)} since last poll

Thesis: MACS999 - Syed Mohammad Osaid Gilani - 7892883
"""

import subprocess
from typing import Dict, Optional, Tuple
from loguru import logger


def parse_net_dev(text: str) -> Tuple[int, int]:
    """Return (tx_bytes, rx_bytes) summed over all interfaces except 'lo'."""
    rx_total = tx_total = 0
    for line in text.splitlines():
        if ":" not in line:
            continue
        iface, data = line.split(":", 1)
        if iface.strip() == "lo":
            continue
        f = data.split()
        if len(f) < 16:
            continue
        rx_total += int(f[0])   # receive bytes
        tx_total += int(f[8])   # transmit bytes
    return tx_total, rx_total


class ContainerNetCounters:
    def __init__(self, containers: Dict[str, str], proc_root: str = "/proc"):
        """containers: agent_id -> docker container name."""
        self.containers = containers
        self.proc_root = proc_root
        self._pid: Dict[str, int] = {}
        self._last: Dict[str, Tuple[int, int]] = {}

    def _lookup_pid(self, name: str) -> Optional[int]:
        try:
            out = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Pid}}", name],
                capture_output=True, text=True, timeout=5)
            pid = int(out.stdout.strip())
            return pid if pid > 0 else None
        except Exception as e:
            logger.debug(f"docker inspect {name} failed: {e}")
            return None

    def _read(self, agent_id: str) -> Optional[Tuple[int, int]]:
        pid = self._pid.get(agent_id)
        for _ in (0, 1):
            if pid is None:
                pid = self._lookup_pid(self.containers[agent_id])
                if pid is None:
                    return None
                self._pid[agent_id] = pid
                self._last.pop(agent_id, None)  # new namespace: restart deltas
            try:
                with open(f"{self.proc_root}/{pid}/net/dev") as fh:
                    return parse_net_dev(fh.read())
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                pid = None                      # container restarted: look up again once
                self._pid.pop(agent_id, None)
        return None

    def poll(self) -> Dict[str, Tuple[int, int]]:
        """Bytes (sent, received) per agent since the previous poll. The first
        poll of an agent, and the first after a restart or counter reset, omit
        that agent (there is no previous reading)."""
        result: Dict[str, Tuple[int, int]] = {}
        for agent_id in self.containers:
            cur = self._read(agent_id)
            if cur is None:
                continue
            prev = self._last.get(agent_id)
            self._last[agent_id] = cur
            if prev is None or cur[0] < prev[0] or cur[1] < prev[1]:
                continue
            result[agent_id] = (cur[0] - prev[0], cur[1] - prev[1])
        return result
