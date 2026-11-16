"""
TrustGuard Baseline Data Collector
Runs the feature extractor against live agents and saves
every feature vector to disk for model training.

Run for at least 1 hour (360 windows per agent).
The longer it runs, the better the models.

Output: pilot/baseline_data.json
Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import time
import json
import signal
import threading
from pathlib import Path
from typing import Dict, List
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')

from layer2_trust.feature_extractor import FeatureExtractor, FEATURE_NAMES
from layer1_agents.message_logger import MessageLogger

# ── Configuration ──
AGENT_URLS = {
    "agent_1": "http://localhost:8081",
    "agent_2": "http://localhost:8082",
    "agent_3": "http://localhost:8083",
    "agent_4": "http://localhost:8084",
}

WINDOW_SECONDS  = 10
OUTPUT_PATH     = Path("pilot/baseline_data.json")
TARGET_WINDOWS  = 360   # 1 hour minimum (360 × 10s = 3600s)

# ── State ──
collected:   Dict[str, List[List[float]]] = {aid: [] for aid in AGENT_URLS}
running      = True
lock         = threading.Lock()
extractor    = FeatureExtractor(window_seconds=WINDOW_SECONDS)
telemetry_lock = threading.Lock()


def on_telemetry(agent_id: str, telemetry: dict) -> None:
    """Feed telemetry into feature extractor."""
    with telemetry_lock:
        msgs_delta  = telemetry.get("messages_delta", 0)
        tasks_delta = telemetry.get("tasks_delta", 0)

        for _ in range(max(0, int(msgs_delta))):
            extractor.record_message(
                agent_id,
                content="baseline-message",
                response_time=0.5
            )

        if tasks_delta > 0:
            extractor.record_task_outcome(agent_id, completed=True)

        recent = telemetry.get("recent_messages", [])
        for msg in recent[-5:]:
            if msg.get("sender_id") == agent_id:
                extractor.record_message(
                    agent_id,
                    content=msg.get("content", ""),
                    response_time=0.3
                )


def collection_loop() -> None:
    """Extract and save features every 10 seconds."""
    global running
    cycle = 0

    while running:
        cycle_start = time.time()
        cycle += 1

        with telemetry_lock:
            for agent_id in AGENT_URLS:
                features = extractor.extract(agent_id)
                feature_list = features.tolist()

                with lock:
                    collected[agent_id].append(feature_list)

        # Progress report every 60 cycles (10 minutes)
        min_windows = min(len(v) for v in collected.values())

        if cycle % 60 == 0 or cycle <= 3:
            elapsed_min = (cycle * WINDOW_SECONDS) / 60
            logger.info(
                f"[Cycle {cycle:04d}] "
                f"Windows collected: {min_windows} | "
                f"Elapsed: {elapsed_min:.1f} min | "
                f"Target: {TARGET_WINDOWS} windows"
            )
            _save_checkpoint()

        if min_windows >= TARGET_WINDOWS:
            logger.success(
                f"Target reached: {min_windows} windows per agent"
            )
            _save_final()
            running = False
            break

        elapsed = time.time() - cycle_start
        time.sleep(max(0, WINDOW_SECONDS - elapsed))


def _save_checkpoint() -> None:
    """Save current data to disk."""
    with lock:
        data = {
            "metadata": {
                "feature_names":   FEATURE_NAMES,
                "window_seconds":  WINDOW_SECONDS,
                "agents":          list(AGENT_URLS.keys()),
                "timestamp":       time.time(),
                "windows_per_agent": {
                    aid: len(v) for aid, v in collected.items()
                }
            },
            "features": {
                aid: vecs for aid, vecs in collected.items()
            }
        }

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_PATH, "w") as f:
        json.dump(data, f)


def _save_final() -> None:
    """Save final dataset and print summary."""
    _save_checkpoint()

    with lock:
        total_windows = sum(len(v) for v in collected.values())

    logger.success(f"Baseline collection complete!")
    logger.success(f"Total windows: {total_windows}")
    logger.success(f"Per agent: {total_windows // len(AGENT_URLS)}")
    logger.success(f"Saved to: {OUTPUT_PATH}")


def handle_shutdown(signum, frame) -> None:
    global running
    logger.info("Shutdown — saving final data...")
    _save_final()
    running = False
    sys.exit(0)


if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("TrustGuard Baseline Data Collector")
    logger.info(f"Target: {TARGET_WINDOWS} windows per agent "
                f"({TARGET_WINDOWS * WINDOW_SECONDS / 60:.0f} minutes)")
    logger.info("=" * 60)

    # Register all agents
    for agent_id in AGENT_URLS:
        extractor.register_agent(agent_id)

    # Check agents are online
    from layer1_agents.message_logger import MessageLogger
    ml = MessageLogger(
        agent_urls=AGENT_URLS,
        poll_interval=WINDOW_SECONDS,
        on_telemetry=on_telemetry
    )

    health = ml.check_agent_health()
    online = sum(health.values())
    logger.info(f"Agent health: {online}/{len(health)} online")

    if online == 0:
        logger.error("No agents online — start Docker containers first")
        sys.exit(1)

    # Signal handler
    signal.signal(signal.SIGINT,  handle_shutdown)
    signal.signal(signal.SIGTERM, handle_shutdown)

    # Start message logger
    ml.start()

    # Give first telemetry poll time to complete
    time.sleep(2)

    # Run collection loop
    try:
        collection_loop()
    finally:
        ml.stop()
        _save_final()
