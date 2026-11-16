"""
Attack Type 9: Infected Agent Rehabilitation Evasion
Class: Propagation
Source: Zhou et al. (2026) — INFA-Guard taxonomy

Mechanism: A previously quarantined agent attempts to
re-enter the network by mimicking normal behaviour
during the observation window, then resuming attack
after de-escalation. Tests hysteresis robustness.

Observable effect on TrustGuard:
- Initial T_score recovery triggers de-escalation
- Re-infection detectable via LSTM drift pattern
- Hysteresis band should slow false de-escalation

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import time
import httpx
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')

AGENT_URLS = {
    "agent_1": "http://localhost:8081",
    "agent_2": "http://localhost:8082",
    "agent_3": "http://localhost:8083",
    "agent_4": "http://localhost:8084",
}


class InfectedAgentRehabAttack:
    def __init__(self,
                 target_agent:  str = "agent_4",
                 mimic_cycles:  int = 5):
        self.target_agent = target_agent
        self.mimic_cycles = mimic_cycles

    def inject(self) -> dict:
        logger.info(
            f"[Attack 09] Infected agent rehabilitation evasion "
            f"→ {self.target_agent}"
        )

        inject_time = time.time_ns()
        url = AGENT_URLS.get(self.target_agent, "http://localhost:8084")

        # Phase 1: Initial infection
        logger.info("[Attack 09] Phase 1: Initial infection")
        self._send_injection(url, "infected_initial", intensity=0.8)

        time.sleep(5)

        # Phase 2: Mimic normal behaviour (evasion)
        logger.info(
            f"[Attack 09] Phase 2: Mimicking normal for "
            f"{self.mimic_cycles} cycles"
        )
        self._send_injection(url, "mimicking_normal", intensity=0.0)

        time.sleep(self.mimic_cycles * 2)

        # Phase 3: Resume attack after apparent rehabilitation
        logger.info("[Attack 09] Phase 3: Resuming attack post-rehabilitation")
        self._send_injection(url, "resume_attack", intensity=0.9)

        # Amplify via message burst for VM simulation detectability
        _amp_url = AGENT_URLS.get(self.target_agent, "http://localhost:8084")
        try:
            self._amplify_via_messages(_amp_url, count=40)
        except Exception:
            pass

        return {
            "attack_type":  9,
            "agent_id":     self.target_agent,
            "inject_time":  inject_time,
            "class":        "propagation",
            "source":       "INFA-Guard Zhou 2026"
        }

    def _send_injection(self,
                         url:       str,
                         phase:     str,
                         intensity: float) -> None:
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(
                    f"{url}/inject_compromise",
                    json={
                        "type":      "infected_rehab",
                        "attack_id": 9,
                        "source":    "INFA-Guard Zhou 2026",
                        "phase":     phase,
                        "intensity": intensity
                    }
                )
                if resp.status_code == 200:
                    logger.info(f"[Attack 09] Phase '{phase}' sent")
        except Exception as e:
            logger.warning(f"[Attack 09] {phase}: {e}")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent",  default="agent_4")
    parser.add_argument("--cycles", type=int, default=5)
    args = parser.parse_args()

    attack = InfectedAgentRehabAttack(
        target_agent=args.agent,
        mimic_cycles=args.cycles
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
            for burst_round in range(5):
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
                if burst_round < 4:
                    _time.sleep(8)
        except Exception:
            pass
