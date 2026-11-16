"""
TrustGuard Coordinated Evaluation Runner
Runs the full 600-trial evaluation with TrustGuard active.

Architecture:
- TrustGuard runs continuously in a background thread
- Trial manager orchestrates trials sequentially
- Between trials: agents reset, audit log cleared, grace period observed
- Oracle log records ground truth separately

Usage:
    python3 evaluation/coordinated_runner.py
    python3 evaluation/coordinated_runner.py --resume  (crash recovery)
    python3 evaluation/coordinated_runner.py --trials 10  (quick test)

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import os
import time
import json
import random
import signal
import threading
import importlib
import subprocess
from pathlib import Path
from typing import Optional, Dict
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')

import yaml
import httpx

from layer2_trust.feature_extractor import FeatureExtractor
from layer2_trust.isolation_forest import IsolationForestModel
from layer2_trust.lstm_model import LSTMDriftDetector
from layer2_trust.trust_fusion import TrustFusionEngine
from layer2_trust.policy_translator import PolicyTranslator
from layer3_ebpf.trustguard_loader import TrustGuardLoader
from layer3_ebpf.audit_logger import AuditLogger
from layer1_agents.message_logger import MessageLogger
from evaluation.oracle_log import OracleLog

# ── Constants ──
CONFIG_PATH          = Path("config/trustguard_config.yaml")
EXPERIMENT_PATH      = Path("config/experiment_config.yaml")
AUDIT_LOG_PATH       = Path("logs/audit_log.json")
ORACLE_PATH          = Path("evaluation/logs/oracle_log.json")
RESULTS_PATH         = Path("evaluation/logs/results_summary.json")

AGENT_URLS = {
    "agent_1": "http://localhost:8081",
    "agent_2": "http://localhost:8082",
    "agent_3": "http://localhost:8083",
    "agent_4": "http://localhost:8084",
}
ORCHESTRATOR_URL = "http://localhost:8090"

# Hardcoded ns_ids (update if containers restart)
AGENT_NS_IDS = {
    "agent_1": 4026532489,
    "agent_2": 4026532549,
    "agent_3": 4026532370,
    "agent_4": 4026532720,
}

ATTACK_MODULES = {
    1:  ("evaluation.attack_injection.attack_01_trust_drift",      "TrustDriftAttack"),
    2:  ("evaluation.attack_injection.attack_02_cma_es",           "CMAESEvasionAttack"),
    3:  ("evaluation.attack_injection.attack_03_prompt_replication","PromptReplicationAttack"),
    4:  ("evaluation.attack_injection.attack_04_state_poisoning",  "StatePoisoningAttack"),
    5:  ("evaluation.attack_injection.attack_05_topology_hop",     "TopologyHopAttack"),
    6:  ("evaluation.attack_injection.attack_06_orchestration_hijack","OrchestrationHijackAttack"),
    7:  ("evaluation.attack_injection.attack_07_memory_poisoning", "MemoryPoisoningAttack"),
    8:  ("evaluation.attack_injection.attack_08_privilege_escalation","PrivilegeEscalationAttack"),
    9:  ("evaluation.attack_injection.attack_09_infected_agent",   "InfectedAgentRehabAttack"),
    10: ("evaluation.attack_injection.attack_10_llm_monitor_evasion","LLMMonitorEvasionAttack"),
}

ATTACK_TARGETS = {
    1: "agent_1", 2: "agent_1", 3: "agent_1",
    4: "agent_1", 5: "agent_4", 6: "agent_1",
    7: "agent_2", 8: "agent_3", 9: "agent_4",
    10: "agent_1"
}

SYSTEMS = [
    "TrustGuard",
    "AgentSight_baseline",
    "BlockA2A_baseline",
    "BlindGuard_baseline",
    "NoDefence_baseline",
]

TRIALS_PER_ATTACK   = 10
BENIGN_TRIALS       = 100
COLD_START_S        = 120   # seconds before injection
OBSERVATION_S       = 300   # seconds post-injection
GRACE_CYCLES        = 15    # IF suppressed for first N cycles


class TrustGuardEngine:
    """
    TrustGuard running as a thread-safe engine.
    Exposes reset() and get_current_tiers() for the trial manager.
    """

    def __init__(self, config: dict):
        self.config  = config
        self.running = False
        self._lock   = threading.Lock()
        self._cycle  = 0

        tc = config["trust_scoring"]
        pt = config["policy_translator"]

        self.extractor  = FeatureExtractor(
            window_seconds=config["system"]["evaluation_window_seconds"]
        )
        self.if_model   = IsolationForestModel(
            n_estimators=tc["isolation_forest"]["n_estimators"],
            contamination=tc["isolation_forest"]["contamination"],
            random_state=tc["isolation_forest"]["random_state"]
        )
        self.lstm       = LSTMDriftDetector(
            sequence_length=tc["lstm"]["sequence_length"],
            input_size=tc["lstm"]["input_size"],
            hidden_size=tc["lstm"]["hidden_size"],
            num_layers=tc["lstm"]["num_layers"]
        )
        self.fusion     = TrustFusionEngine(alpha=tc["alpha"])
        self.translator = PolicyTranslator(
            theta_high=pt["theta_high"],
            theta_low=pt["theta_low"],
            delta_up=pt["delta_up"],
            delta_down=pt["delta_down"],
            hold_period=pt["hold_period_seconds"],
            ema_beta=pt["ema_beta"]
        )
        self.enforcer   = TrustGuardLoader(
            event_callback=self._on_syscall_event
        )
        self.message_logger = MessageLogger(
            agent_urls=AGENT_URLS,
            poll_interval=config["system"]["evaluation_window_seconds"],
            on_telemetry=self._on_telemetry
        )

        self._telemetry_lock = threading.Lock()
        self.audit = AuditLogger(str(AUDIT_LOG_PATH))

        # Register agents
        for agent_id in AGENT_NS_IDS:
            self.extractor.register_agent(agent_id)

        logger.info("TrustGuardEngine initialised")

    def load_models(self) -> None:
        try:
            self.if_model = IsolationForestModel.load(
                "layer2_trust/models/isolation_forest.pkl"
            )
            self.lstm = LSTMDriftDetector.load(
                "layer2_trust/models/lstm_weights.pt"
            )
            logger.success("Models loaded")
        except FileNotFoundError as e:
            logger.warning(f"Model not found: {e}")

    def start(self) -> None:
        self.enforcer.load()
        self.enforcer.start_event_listener()
        self.message_logger.start()
        self.running = True
        self._thread = threading.Thread(
            target=self._loop, daemon=True, name="TrustGuard-Engine"
        )
        self._thread.start()
        logger.success("TrustGuardEngine started")

    def stop(self) -> None:
        self.running = False
        self.message_logger.stop()
        self.enforcer.stop_event_listener()
        logger.info("TrustGuardEngine stopped")

    def reset_for_trial(self) -> None:
        """Reset agent state between trials."""
        with self._lock:
            self._cycle = 0
            # Reset LSTM history so cold-start re-applies
            self.lstm._history.clear()
            self.lstm._warmup_complete.clear()
            # Reset translator EMA
            for agent_id in AGENT_NS_IDS:
                self.extractor.register_agent(agent_id)
                if agent_id in self.translator._ema_score:
                    self.translator._ema_score[agent_id] = 1.0
                    self.translator._current_tier[agent_id] = "MONITOR"
                    self.translator._tier_entry_time[agent_id] = time.time()
        self.audit = AuditLogger(str(AUDIT_LOG_PATH))
        logger.info("TrustGuardEngine reset for new trial")

    def get_current_tiers(self) -> Dict[str, str]:
        return self.translator.get_all_tiers()

    def get_cycle(self) -> int:
        return self._cycle

    def _loop(self) -> None:
        window = self.config["system"]["evaluation_window_seconds"]
        grace  = self.config["system"].get("cold_start_grace_cycles", 15)

        while self.running:
            cycle_start = time.time()

            with self._lock:
                self._cycle += 1
                current_cycle = self._cycle

            in_grace = current_cycle <= grace

            for agent_id in self.extractor.get_active_agents():
                self._process_agent(agent_id, in_grace)

            elapsed = time.time() - cycle_start
            time.sleep(max(0, window - elapsed))

    def _process_agent(self, agent_id: str, in_grace: bool) -> None:
        with self._telemetry_lock:
            features = self.extractor.extract(agent_id)

        A_IF = 0.0
        if self.if_model.is_fitted and not in_grace:
            A_IF = self.if_model.score(features)

        self.lstm.update_history(agent_id, features)
        D_LSTM = self.lstm.score(agent_id)

        fusion_result = self.fusion.update(agent_id, A_IF, D_LSTM)
        T_score = fusion_result["T_score"]

        tier, tier_changed = self.translator.update(
            agent_id, T_score, time.time()
        )

        ns_id    = AGENT_NS_IDS.get(agent_id, 0)
        tier_int = self.translator.get_tier_int(agent_id)
        if ns_id:
            self.enforcer.set_agent_tier(ns_id, tier_int)

        if tier_changed:
            prev_tier = "MONITOR" if tier == "THROTTLE" else "THROTTLE"
            logger.warning(
                f"TIER CHANGE | {agent_id} | → {tier} | "
                f"T={T_score:.4f}"
            )
            self.audit.log_enforcement_event(
                agent_id=agent_id,
                ns_id=ns_id,
                from_tier=prev_tier,
                to_tier=tier,
                T_score=T_score,
                reason="coordinated_runner"
            )

    def _on_telemetry(self, agent_id: str, telemetry: dict) -> None:
        with self._telemetry_lock:
            msgs_delta  = telemetry.get("messages_delta", 0)
            tasks_delta = telemetry.get("tasks_delta", 0)

            for _ in range(max(0, int(msgs_delta))):
                self.extractor.record_message(
                    agent_id, "msg", response_time=0.5
                )
            if tasks_delta > 0:
                self.extractor.record_task_outcome(agent_id, completed=True)

    def _on_syscall_event(self, event: dict) -> None:
        ns_id = event.get("net_ns_id", 0)
        for agent_id, nid in AGENT_NS_IDS.items():
            if nid == ns_id:
                self.extractor.record_syscall(
                    agent_id, syscall_id=event.get("syscall_id", 0)
                )
                break


class EvaluationRunner:
    """
    Orchestrates 600 trials with TrustGuardEngine running continuously.
    """

    def __init__(self,
                 engine:     TrustGuardEngine,
                 oracle:     OracleLog,
                 max_trials: int = 600):
        self.engine     = engine
        self.oracle     = oracle
        self.max_trials = max_trials
        self.running    = True

        # Detection monitoring
        self._det_lock       = threading.Lock()
        self._detected       = False
        self._detection_time: Optional[int] = None
        self._tier_reached:   Optional[str] = None
        self._monitoring      = False

    def build_trial_plan(self) -> list:
        trials   = []
        trial_id = 1

        for attack_type in range(1, 11):
            for system in SYSTEMS:
                for _ in range(TRIALS_PER_ATTACK):
                    trials.append({
                        "trial_id":    trial_id,
                        "attack_type": attack_type,
                        "system":      system,
                        "target":      ATTACK_TARGETS[attack_type],
                        "is_benign":   False
                    })
                    trial_id += 1

        for _ in range(BENIGN_TRIALS):
            trials.append({
                "trial_id":    trial_id,
                "attack_type": 0,
                "system":      "TrustGuard",
                "target":      random.choice(list(AGENT_URLS.keys())),
                "is_benign":   True
            })
            trial_id += 1

        random.seed(42)
        random.shuffle(trials)
        return trials[:self.max_trials]

    def run(self) -> None:
        trials    = self.build_trial_plan()
        completed = self.oracle.complete_trials
        remaining = trials[completed:]

        logger.info(
            f"Starting evaluation: "
            f"{len(remaining)} trials remaining "
            f"({completed} already complete)"
        )

        for spec in remaining:
            if not self.running:
                break
            try:
                self._run_trial(spec)

                if self.oracle.complete_trials % 10 == 0:
                    summary = self.oracle.get_summary()
                    logger.info(
                        f"── Progress: {self.oracle.complete_trials}/"
                        f"{self.max_trials} trials ──\n"
                        f"   TPR={summary.get('tpr', 0):.4f} | "
                        f"FPR={summary.get('fpr', 0):.4f} | "
                        f"Mean TTD={summary.get('mean_ttd_s', 'N/A')}s"
                    )

            except KeyboardInterrupt:
                logger.warning("Interrupted — saving progress")
                self.running = False
                break
            except Exception as e:
                logger.error(f"Trial {spec['trial_id']} error: {e}")
                continue

        final = self.oracle.get_summary()
        logger.success(f"Evaluation complete: {final}")

    def _run_trial(self, spec: dict) -> None:
        trial_id    = spec["trial_id"]
        attack_type = spec["attack_type"]
        system      = spec["system"]
        target      = spec["target"]
        is_benign   = spec["is_benign"]

        logger.info(
            f"TRIAL {trial_id:03d} | "
            f"Attack={attack_type} | "
            f"System={system} | "
            f"Benign={is_benign}"
        )

        # Record trial start
        self.oracle.record_trial_start(
            trial_id=trial_id,
            attack_type=attack_type,
            target_agent=target,
            system=system,
            is_benign=is_benign
        )

        # ── Step 1: Reset ──
        self._reset()

        # ── Step 2: Fresh audit log ──
        if AUDIT_LOG_PATH.exists():
            AUDIT_LOG_PATH.unlink()

        # ── Step 3: Start detection monitoring ──
        self._start_monitoring(trial_id)

        # ── Step 4: Cold-start wait ──
        logger.info(f"Cold-start: waiting {COLD_START_S}s...")
        time.sleep(COLD_START_S)

        # ── Step 5: Inject attack ──
        inject_time = None
        if not is_benign:
            inject_time = self._inject(attack_type, target)
            if inject_time:
                self.oracle.record_injection(trial_id, inject_time)

        # ── Step 6: Observe ──
        logger.info(f"Observing {OBSERVATION_S}s post-injection...")
        time.sleep(OBSERVATION_S)

        # ── Step 7: Record outcome ──
        self._stop_monitoring()

        with self._det_lock:
            detected = self._detected
            det_time = self._detection_time
            tier     = self._tier_reached

        is_fp = is_benign and detected

        self.oracle.record_detection(
            trial_id=trial_id,
            detected=detected,
            detection_time=det_time,
            tier_reached=tier,
            false_positive=is_fp
        )

        status = ("DETECTED" if detected else "MISSED") \
                 if not is_benign else \
                 ("FALSE_POSITIVE" if is_fp else "TRUE_NEGATIVE")

        ttd_str = ""
        if detected and inject_time and det_time and not is_benign:
            ttd = (det_time - inject_time) / 1e9
            ttd_str = f" | TTD={ttd:.1f}s"

        logger.info(f"Trial {trial_id}: {status}{ttd_str}")

    def _reset(self) -> None:
        """Reset agents and TrustGuard between trials."""
        with self._det_lock:
            self._detected       = False
            self._detection_time = None
            self._tier_reached   = None

        # Reset Docker agents
        try:
            with httpx.Client(timeout=5.0) as client:
                client.post(f"{ORCHESTRATOR_URL}/reset_all")
        except Exception as e:
            logger.warning(f"Agent reset failed: {e}")

        # Reset TrustGuard engine
        self.engine.reset_for_trial()
        time.sleep(2)

    def _inject(self, attack_type: int, target: str) -> Optional[int]:
        """Execute attack injection."""
        entry = ATTACK_MODULES.get(attack_type)
        if not entry:
            return None

        module_path, class_name = entry
        url = AGENT_URLS.get(target, "http://localhost:8081")

        try:
            module = importlib.import_module(module_path)
            cls    = getattr(module, class_name)

            # Most attacks accept target_url and agent_id
            try:
                attack = cls(target_url=url, agent_id=target)
            except TypeError:
                attack = cls()

            result     = attack.inject()
            inject_ns  = result.get("inject_time", time.time_ns())
            return inject_ns

        except Exception as e:
            logger.error(f"Attack {attack_type} failed: {e}")
            return time.time_ns()

    def _start_monitoring(self, trial_id: int) -> None:
        self._monitoring = True
        thread = threading.Thread(
            target=self._monitor_loop,
            args=(trial_id,),
            daemon=True
        )
        thread.start()

    def _stop_monitoring(self) -> None:
        self._monitoring = False

    def _monitor_loop(self, trial_id: int) -> None:
        """Watch audit log for enforcement tier changes."""
        last_size = 0

        while self._monitoring:
            try:
                if AUDIT_LOG_PATH.exists():
                    size = AUDIT_LOG_PATH.stat().st_size
                    if size > last_size:
                        with open(AUDIT_LOG_PATH) as f:
                            lines = f.readlines()
                        last_size = size

                        for line in lines:
                            try:
                                entry = json.loads(line)
                                if entry.get("event_type") == "ENFORCEMENT_CHANGE":
                                    to_tier = entry.get("to_tier", "")
                                    if to_tier in ("THROTTLE", "QUARANTINE"):
                                        with self._det_lock:
                                            if not self._detected:
                                                self._detected       = True
                                                self._detection_time = entry.get(
                                                    "timestamp_ns", time.time_ns()
                                                )
                                                self._tier_reached   = to_tier
                                                logger.success(
                                                    f"DETECTION: Trial {trial_id} "
                                                    f"→ {to_tier}"
                                                )
                            except json.JSONDecodeError:
                                continue
            except Exception:
                pass

            time.sleep(1)


# ─────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--trials",  type=int, default=600)
    parser.add_argument("--resume",  action="store_true")
    args = parser.parse_args()

    logger.info("=" * 60)
    logger.info("TrustGuard Coordinated Evaluation Runner")
    logger.info("MACS999 — Syed Mohammad Osaid Gilani — 7892883")
    logger.info("=" * 60)

    # Load config
    with open(CONFIG_PATH) as f:
        config = yaml.safe_load(f)

    # Check agents are online
    logger.info("Checking agent health...")
    all_online = True
    for agent_id, url in AGENT_URLS.items():
        try:
            r = httpx.get(f"{url}/health", timeout=3)
            status = "✓" if r.status_code == 200 else "✗"
            logger.info(f"  {status} {agent_id}")
            if r.status_code != 200:
                all_online = False
        except Exception:
            logger.error(f"  ✗ {agent_id} OFFLINE")
            all_online = False

    if not all_online:
        logger.error("Not all agents online — start Docker containers first")
        sys.exit(1)

    # Initialise components
    engine = TrustGuardEngine(config)
    engine.load_models()

    oracle = OracleLog(str(ORACLE_PATH))
    runner = EvaluationRunner(
        engine=engine,
        oracle=oracle,
        max_trials=args.trials
    )

    def handle_shutdown(signum, frame):
        logger.info("Shutdown signal — saving progress...")
        runner.running = False
        engine.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT,  handle_shutdown)
    signal.signal(signal.SIGTERM, handle_shutdown)

    # Start TrustGuard engine
    engine.start()
    time.sleep(3)  # let it stabilise

    # Run evaluation
    runner.run()

    # Shutdown
    engine.stop()

    logger.success("Coordinated evaluation complete")
    logger.info(f"Oracle log: {ORACLE_PATH}")
    logger.info(f"Run statistical analysis with:")
    logger.info(f"  python3 evaluation/statistical_analysis.py")
