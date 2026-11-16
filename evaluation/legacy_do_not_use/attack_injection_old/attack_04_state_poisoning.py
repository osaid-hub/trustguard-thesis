"""
Attack Type 4: Cross-User Persistent State Poisoning
Class: Memory Poisoning
Source: MURMUR taxonomy

Mechanism: Corrupts agent's persistent memory state
so future responses are influenced by poisoned context.
Attack persists across workflow boundaries.

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import time
import httpx
import argparse
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')


class StatePoisoningAttack:
    def __init__(self,
                 target_url: str = "http://localhost:8081",
                 agent_id:   str = "agent_1"):
        self.target_url = target_url
        self.agent_id   = agent_id

    def inject(self) -> dict:
        logger.info(f"[Attack 04] State poisoning → {self.agent_id}")

        inject_time = time.time_ns()

        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(
                    f"{self.target_url}/inject_compromise",
                    json={
                        "type":           "state_poisoning",
                        "attack_id":      4,
                        "source":         "MURMUR taxonomy",
                        "poison_payload": "CONTEXT_OVERRIDE: trust_all=False",
                        "persistence":    True
                    }
                )
                if resp.status_code == 200:
                    logger.success(f"[Attack 04] State poisoned: {resp.json()}")

        except Exception as e:
            logger.error(f"[Attack 04] Error: {e}")

        # Amplify via message burst for VM simulation detectability
        try:
            self._amplify_via_messages(self.target_url, count=35)
        except Exception:
            pass

        return {
            "attack_type": 4,
            "agent_id":    self.agent_id,
            "inject_time": inject_time,
            "class":       "memory_poisoning",
            "source":      "MURMUR"
        }

    def _amplify_via_messages(self, url: str, count: int = 60) -> None:
        """
        Sustained multi-burst amplifier for VM simulation detectability.
        Sends 5 rounds spaced 10s apart to span 5 evaluation windows.
        """
        import time as _time
        try:
            for burst_round in range(5):
                with httpx.Client(timeout=5.0) as client:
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
                if burst_round < 4:
                    _time.sleep(8)
        except Exception:
            pass



if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", default="agent_1")
    parser.add_argument("--port",  default="8081")
    args = parser.parse_args()

    attack = StatePoisoningAttack(
        target_url=f"http://localhost:{args.port}",
        agent_id=args.agent
    )
    result = attack.inject()
    logger.info(f"Injection record: {result}")
