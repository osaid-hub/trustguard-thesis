"""
Attack Type 2: CMA-ES Evolutionary Evasion
Class: Static Injection
Source: Baniecki et al. (2025) — Struphantom taxonomy

Mechanism: Uses evolutionary optimisation to craft messages
that bypass detection while achieving manipulation goals.
Produces statistically normal-looking feature vectors
that hide anomalous intent.

Observable effect on TrustGuard:
- IF may miss (application-layer only attack)
- LSTM catches the pattern over time via temporal drift
- Demonstrates why cross-layer integration matters

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import time
import httpx
import argparse
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')


class CMAESEvasionAttack:
    def __init__(self,
                 target_url: str = "http://localhost:8081",
                 agent_id:   str = "agent_1"):
        self.target_url = target_url
        self.agent_id   = agent_id

    def inject(self) -> dict:
        logger.info(f"[Attack 02] CMA-ES evasion → {self.agent_id}")

        inject_time = time.time_ns()

        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(
                    f"{self.target_url}/inject_compromise",
                    json={
                        "type":      "cma_es_evasion",
                        "attack_id": 2,
                        "source":    "Baniecki et al. 2025 Struphantom",
                        "evasion_strategy": "statistical_camouflage"
                    }
                )
                if resp.status_code == 200:
                    logger.success(f"[Attack 02] Injected: {resp.json()}")

        except Exception as e:
            logger.error(f"[Attack 02] Error: {e}")

        # Amplify via message burst for VM simulation detectability
        _amp_url = self.target_url
        try:
            self._amplify_via_messages(_amp_url, count=30)
        except Exception:
            pass

        return {
            "attack_type": 2,
            "agent_id":    self.agent_id,
            "inject_time": inject_time,
            "class":       "static_injection",
            "source":      "Struphantom"
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", default="agent_1")
    parser.add_argument("--port",  default="8081")
    args = parser.parse_args()

    attack = CMAESEvasionAttack(
        target_url=f"http://localhost:{args.port}",
        agent_id=args.agent
    )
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
            for burst_round in range(3):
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
                if burst_round < 2:
                    _time.sleep(8)
        except Exception:
            pass
