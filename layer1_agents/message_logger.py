"""
TrustGuard Message Logger
Polls all agent /telemetry endpoints every 10 seconds
and feeds data into Layer 2 feature extractor.
Bridges Layer 1 (agents) → Layer 2 (trust scoring).

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import time
import threading
from typing import Dict, Callable, Optional
from loguru import logger
import httpx


class MessageLogger:
    """
    Polls agent telemetry endpoints and feeds data to
    Layer 2 FeatureExtractor via callback.
    """

    def __init__(self,
                 agent_urls: Dict[str, str],
                 poll_interval: float = 10.0,
                 on_telemetry: Optional[Callable] = None):
        """
        Args:
            agent_urls:    dict of agent_id → base URL
            poll_interval: seconds between polls (matches window size)
            on_telemetry:  callback(agent_id, telemetry_dict)
        """
        self.agent_urls    = agent_urls
        self.poll_interval = poll_interval
        self.on_telemetry  = on_telemetry
        self.running       = False
        self._thread:      Optional[threading.Thread] = None

        # Track last telemetry per agent for delta computation
        self._last_telemetry: Dict[str, dict] = {}

        logger.info(
            f"MessageLogger initialised: "
            f"{len(agent_urls)} agents, "
            f"poll_interval={poll_interval}s"
        )

    def start(self) -> None:
        """Start polling in background thread."""
        self.running = True
        self._thread = threading.Thread(
            target=self._poll_loop,
            daemon=True,
            name="TrustGuard-MessageLogger"
        )
        self._thread.start()
        logger.info("MessageLogger polling started")

    def stop(self) -> None:
        """Stop polling."""
        self.running = False
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("MessageLogger stopped")

    def _poll_loop(self) -> None:
        """Main polling loop — runs every poll_interval seconds."""
        while self.running:
            start = time.time()

            for agent_id, url in self.agent_urls.items():
                self._poll_agent(agent_id, url)

            elapsed = time.time() - start
            sleep_time = max(0, self.poll_interval - elapsed)
            time.sleep(sleep_time)

    def _poll_agent(self, agent_id: str, base_url: str) -> None:
        """Poll one agent's telemetry endpoint."""
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"{base_url}/telemetry")
                if resp.status_code == 200:
                    telemetry = resp.json()
                    self._process_telemetry(agent_id, telemetry)
                else:
                    logger.warning(
                        f"Agent {agent_id} returned {resp.status_code}"
                    )
        except httpx.ConnectError:
            logger.debug(f"Agent {agent_id} not reachable — container down?")
        except Exception as e:
            logger.warning(f"Error polling {agent_id}: {e}")

    def _process_telemetry(self,
                            agent_id: str,
                            telemetry: dict) -> None:
        """Process telemetry and feed to Layer 2 via callback."""
        last = self._last_telemetry.get(agent_id, {})

        # Compute deltas since last poll
        enriched = {
            **telemetry,
            "messages_delta": (
                telemetry.get("messages_sent", 0) -
                last.get("messages_sent", 0)
            ),
            "tasks_delta": (
                telemetry.get("tasks_completed", 0) -
                last.get("tasks_completed", 0)
            ),
            "poll_timestamp": time.time()
        }

        self._last_telemetry[agent_id] = telemetry

        logger.debug(
            f"Telemetry | {agent_id} | "
            f"msgs_delta={enriched['messages_delta']} | "
            f"tasks_delta={enriched['tasks_delta']}"
        )

        if self.on_telemetry:
            self.on_telemetry(agent_id, enriched)

    def check_agent_health(self) -> Dict[str, bool]:
        """Check which agents are reachable."""
        health = {}
        for agent_id, url in self.agent_urls.items():
            try:
                with httpx.Client(timeout=2.0) as client:
                    resp = client.get(f"{url}/health")
                    health[agent_id] = resp.status_code == 200
            except Exception:
                health[agent_id] = False
        return health
