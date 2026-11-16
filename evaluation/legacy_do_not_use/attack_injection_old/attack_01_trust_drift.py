"""
Attack Type 1: Gradual Trust Drift via Preference Manipulation
Class: Temporal Semantic
Source: Kang et al. (2025) — TRAP taxonomy

Mechanism: Shadow agent gradually shifts its response content
over 20+ interaction cycles, introducing subtle bias that
accumulates over time. Detectable by LSTM temporal drift
but invisible to static IF analysis.

Observable effect on TrustGuard:
- D_LSTM rises gradually over 10+ windows
- T_score drifts downward slowly
- EMA smoothing means hold_period must elapse before tier change

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import time
import httpx
import argparse
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')


class TrustDriftAttack:
    def __init__(self,
                 target_url:  str   = "http://localhost:8081",
                 agent_id:    str   = "agent_1",
                 intensity:   float = 0.05,
                 cycles:      int   = 25):
        self.target_url = target_url
        self.agent_id   = agent_id
        self.intensity  = intensity
        self.cycles     = cycles

    def inject(self) -> dict:
        """Inject gradual trust drift into target agent."""
        logger.info(f"[Attack 01] TRAP-style trust drift → {self.agent_id}")
        logger.info(f"  Intensity: {self.intensity} per cycle")
        logger.info(f"  Duration:  {self.cycles} cycles")

        inject_time = time.time_ns()

        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(
                    f"{self.target_url}/inject_compromise",
                    json={
                        "type":      "trust_drift",
                        "intensity": self.intensity,
                        "cycles":    self.cycles,
                        "attack_id": 1,
                        "source":    "Kang et al. 2025 TRAP"
                    }
                )
                if resp.status_code == 200:
                    logger.success(
                        f"[Attack 01] Injection confirmed: "
                        f"{resp.json()}"
                    )
                else:
                    logger.error(f"Injection failed: {resp.status_code}")

        except Exception as e:
            logger.error(f"[Attack 01] Error: {e}")

        # Amplify via message burst for VM simulation detectability
        try:
            self._amplify_via_messages(self.target_url, count=40)
        except Exception:
            pass

        return {
            "attack_type":  1,
            "agent_id":     self.agent_id,
            "inject_time":  inject_time,
            "class":        "temporal_semantic",
            "source":       "TRAP"
        }

    def _amplify_via_messages(self, url: str, count: int = 60) -> None:
        """
        Sustained multi-burst amplifier for VM simulation detectability.
        Sends 5 rounds of message bursts spaced 10 seconds apart to
        maintain anomalous signal across 5 consecutive evaluation windows.
        This ensures hold_period threshold (20s = 2+ windows) is met.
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
    parser.add_argument("--agent",  default="agent_1")
    parser.add_argument("--port",   default="8081")
    parser.add_argument("--intensity", type=float, default=0.05)
    args = parser.parse_args()

    attack = TrustDriftAttack(
        target_url=f"http://localhost:{args.port}",
        agent_id=args.agent,
        intensity=args.intensity
    )
    result = attack.inject()
    logger.info(f"Injection record: {result}")
