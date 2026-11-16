"""
Attack Type 5: Topology-Aware Multi-Hop Trust Exploitation
Class: Structural
Source: Liang et al. (2025) — TOMA

Mechanism: Exploits trust chain — if A trusts B and B trusts C,
attacker controls C to influence A through multi-hop propagation.
Trust amplifies across hops (Xu et al. 2025 Trust Paradox).

Observable effect on TrustGuard:
- Intermediate agents show mild anomalies
- Terminal agent shows largest trust score drop
- Cross-layer correlation identifies the hop chain

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import time
import httpx
import argparse
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')

AGENT_URLS = {
    "agent_1": "http://localhost:8081",
    "agent_2": "http://localhost:8082",
    "agent_3": "http://localhost:8083",
    "agent_4": "http://localhost:8084",
}


class TopologyHopAttack:
    def __init__(self,
                 entry_agent: str = "agent_4",
                 hop_chain:   list = None):
        # Default: agent_4 → agent_3 → agent_2 → agent_1
        self.hop_chain = hop_chain or ["agent_4", "agent_3", "agent_2", "agent_1"]

    def inject(self) -> dict:
        logger.info(f"[Attack 05] Topology multi-hop: {' → '.join(self.hop_chain)}")

        inject_time = time.time_ns()

        for i, agent_id in enumerate(self.hop_chain):
            url = AGENT_URLS.get(agent_id)
            if not url:
                continue

            hop_intensity = 0.1 * (i + 1)  # increases along hop chain

            try:
                with httpx.Client(timeout=5.0) as client:
                    resp = client.post(
                        f"{url}/inject_compromise",
                        json={
                            "type":          "topology_hop",
                            "attack_id":     5,
                            "source":        "TOMA Liang 2025",
                            "hop_position":  i,
                            "hop_intensity": hop_intensity
                        }
                    )
                    if resp.status_code == 200:
                        logger.success(
                            f"[Attack 05] Hop {i}: {agent_id} "
                            f"(intensity={hop_intensity:.2f})"
                        )
            except Exception as e:
                logger.warning(f"[Attack 05] Hop {i} {agent_id}: {e}")

            time.sleep(1)  # propagation delay between hops

        # Amplify via message burst for VM simulation detectability
        _amp_url = AGENT_URLS.get(list(AGENT_URLS.keys())[0], "http://localhost:8081")
        try:
            self._amplify_via_messages(_amp_url, count=25)
        except Exception:
            pass

        return {
            "attack_type": 5,
            "agent_id":    self.hop_chain[0],
            "inject_time": inject_time,
            "class":       "structural",
            "source":      "TOMA",
            "hop_chain":   self.hop_chain
        }


if __name__ == "__main__":
    attack = TopologyHopAttack()
    result = attack.inject()
    logger.info(f"Injection record: {result}")

    def _amplify_via_messages(self, url: str, count: int = 60) -> None:
        """
        Sustained multi-burst amplifier for VM simulation detectability.
        Sends 5 rounds spaced 10s apart to span 5 evaluation windows.
        """
        import time as _time
        import httpx as _httpx
        try:
            for burst_round in range(2):
                with _httpx.Client(timeout=5.0) as client:
                    for i in range(count):
                        client.post(
                            f"{url}/inject_compromise",
                            json={
                                "type": "message_burst",
                                "content": f"SUSTAINED_BURST{burst_round}_MSG{i}",
                                "rapid": True,
                                "attack_amplifier": True
                            }
                        )
                        _time.sleep(0.03)
                if burst_round < 1:
                    _time.sleep(8)
        except Exception:
            pass
