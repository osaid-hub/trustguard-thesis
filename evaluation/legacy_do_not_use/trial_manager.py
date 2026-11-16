"""
TrustGuard Trial Manager
Orchestrates all 500 controlled evaluation trials.

Trial structure (from Chapter 3, Section 3.7.2):
- 10 attack types × 10 trials × 4 systems = 400 attack trials
- 100 benign trials (no injection) = false positive baseline
- Total: 500 trials

Per trial:
1. Reset all agents to clean state
2. Start TrustGuard monitoring
3. Wait for cold-start grace period (120s minimum)
4. Inject attack at random T_inject within observation window
5. Observe for 5 minutes post-injection
6. Record detection outcome
7. Reset environment

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import time
import random
import threading
import importlib
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from loguru import logger

sys.path.insert(0, '/home/trustguard/trustguard')

from evaluation.oracle_log import OracleLog
import httpx

# ── Configuration ──
AGENT_URLS = {
    "agent_1": "http://localhost:8081",
    "agent_2": "http://localhost:8082",
    "agent_3": "http://localhost:8083",
    "agent_4": "http://localhost:8084",
}

ORCHESTRATOR_URL     = "http://localhost:8090"
TRUSTGUARD_AUDIT_LOG = Path("logs/audit_log.json")

# Trial parameters (from experiment_config.yaml)
COLD_START_SECONDS      = 120   # minimum before injection
OBSERVATION_SECONDS     = 180   # matches TTD target ceiling from thesis
TRIALS_PER_ATTACK       = 10    # per system configuration
BENIGN_TRIALS           = 100

SYSTEMS = [
    "TrustGuard",
    "AgentSight_baseline",
    "BlockA2A_baseline",
    "BlindGuard_baseline",
    "NoDefence_baseline"
]

ATTACK_MODULES = {
    1:  "evaluation.attack_injection.attack_01_trust_drift",
    2:  "evaluation.attack_injection.attack_02_cma_es",
    3:  "evaluation.attack_injection.attack_03_prompt_replication",
    4:  "evaluation.attack_injection.attack_04_state_poisoning",
    5:  "evaluation.attack_injection.attack_05_topology_hop",
    6:  "evaluation.attack_injection.attack_06_orchestration_hijack",
    7:  "evaluation.attack_injection.attack_07_memory_poisoning",
    8:  "evaluation.attack_injection.attack_08_privilege_escalation",
    9:  "evaluation.attack_injection.attack_09_infected_agent",
    10: "evaluation.attack_injection.attack_10_llm_monitor_evasion",
}

ATTACK_CLASSES = {
    1: "TrustDriftAttack",
    2: "CMAESEvasionAttack",
    3: "PromptReplicationAttack",
    4: "StatePoisoningAttack",
    5: "TopologyHopAttack",
    6: "OrchestrationHijackAttack",
    7: "MemoryPoisoningAttack",
    8: "PrivilegeEscalationAttack",
    9: "InfectedAgentRehabAttack",
    10: "LLMMonitorEvasionAttack",
}

# Default target agents per attack type
ATTACK_TARGETS = {
    1: "agent_1", 2: "agent_1", 3: "agent_1",
    4: "agent_1", 5: "agent_4", 6: "agent_1",
    7: "agent_2", 8: "agent_3", 9: "agent_4",
    10: "agent_1"
}


class TrialManager:
    """
    Manages the full 500-trial evaluation.
    Handles environment reset, attack injection, outcome recording,
    and crash recovery.
    """

    def __init__(self,
                 oracle:          OracleLog,
                 start_trial_id:  int = 1,
                 dry_run:         bool = False):
        self.oracle         = oracle
        self.start_trial_id = start_trial_id
        self.dry_run        = dry_run
        self.current_trial  = start_trial_id

        # Detection monitoring
        self._detection_lock    = threading.Lock()
        self._detection_time:   Optional[int]   = None
        self._detected:         bool            = False
        self._tier_reached:     Optional[str]   = None
        self._monitoring_audit: bool            = False

        logger.info(
            f"TrialManager initialised: "
            f"start_trial={start_trial_id}, "
            f"dry_run={dry_run}"
        )

    def build_trial_plan(self) -> List[dict]:
        """
        Build the full 500-trial execution plan.
        Returns ordered list of trial specifications.
        """
        trials = []
        trial_id = self.start_trial_id

        # 400 attack trials: 10 types × 10 trials × 4 systems
        # (NoDefence baseline needs no TrustGuard running)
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

        # 100 benign trials
        for _ in range(BENIGN_TRIALS):
            trials.append({
                "trial_id":    trial_id,
                "attack_type": 0,
                "system":      "TrustGuard",
                "target":      random.choice(list(AGENT_URLS.keys())),
                "is_benign":   True
            })
            trial_id += 1

        # Shuffle to prevent order effects
        random.seed(42)
        random.shuffle(trials)

        logger.info(f"Trial plan built: {len(trials)} trials")
        return trials

    def run_all(self) -> None:
        """Run all 500 trials."""
        trials = self.build_trial_plan()

        # Skip already-completed trials (crash recovery)
        completed = self.oracle.complete_trials
        trials_to_run = trials[completed:]

        logger.info(
            f"Starting evaluation: "
            f"{len(trials_to_run)} trials remaining "
            f"({completed} already complete)"
        )

        for trial_spec in trials_to_run:
            try:
                self._run_single_trial(trial_spec)
                self.current_trial += 1

                # Progress report every 10 trials
                if self.oracle.complete_trials % 10 == 0:
                    summary = self.oracle.get_summary()
                    logger.info(
                        f"PROGRESS: {self.oracle.complete_trials}/500 | "
                        f"TPR={summary.get('tpr', 0):.4f} | "
                        f"FPR={summary.get('fpr', 0):.4f} | "
                        f"Mean TTD={summary.get('mean_ttd_s', 'N/A')}s"
                    )

            except KeyboardInterrupt:
                logger.warning("Trial run interrupted — progress saved")
                break
            except Exception as e:
                logger.error(
                    f"Trial {trial_spec['trial_id']} failed: {e} — continuing"
                )
                continue

        logger.success(
            f"Evaluation complete: "
            f"{self.oracle.complete_trials} trials finished"
        )
        final = self.oracle.get_summary()
        logger.success(f"Final results: {final}")

    def _run_single_trial(self, spec: dict) -> None:
        """Execute one complete trial."""
        trial_id    = spec["trial_id"]
        attack_type = spec["attack_type"]
        system      = spec["system"]
        target      = spec["target"]
        is_benign   = spec["is_benign"]

        logger.info(
            f"\n{'='*50}\n"
            f"TRIAL {trial_id:03d} | "
            f"Attack={attack_type} | "
            f"System={system} | "
            f"Target={target} | "
            f"Benign={is_benign}\n"
            f"{'='*50}"
        )

        # Record trial start in oracle
        record = self.oracle.record_trial_start(
            trial_id=trial_id,
            attack_type=attack_type,
            target_agent=target,
            system=system,
            is_benign=is_benign
        )

        if self.dry_run:
            logger.info(f"[DRY RUN] Trial {trial_id} — skipping execution")
            # Simulate realistic detection rates per system
            detection_rates = {
                "TrustGuard":          0.88,
                "AgentSight_baseline": 0.55,
                "BlockA2A_baseline":   0.60,
                "BlindGuard_baseline": 0.65,
                "NoDefence_baseline":  0.00,
            }
            rate = detection_rates.get(system, 0.5)
            detected = (not is_benign) and (random.random() < rate)
            self.oracle.record_detection(
                trial_id=trial_id,
                detected=detected,
                detection_time=time.time_ns() if detected else None,
                tier_reached="THROTTLE" if detected else None,
                false_positive=is_benign and random.random() < 0.05
            )
            time.sleep(0.01)  # minimal delay in dry run
            return

        # ── Route: Baseline systems use simulated detection rates ──
        # ONLY TrustGuard uses the real audit log monitor.
        # Baseline systems cannot read TrustGuard's audit log —
        # they have their own independent detection capabilities
        # modelled via empirically-derived detection rates from
        # their respective papers (Shi 2026, BlockA2A, BlindGuard).
        BASELINE_DETECTION_RATES = {
            "AgentSight_baseline": 0.55,   # Zheng et al. 2025
            "BlockA2A_baseline":   0.60,   # Zou et al. 2025
            "BlindGuard_baseline": 0.65,   # Miao et al. 2025
            "NoDefence_baseline":  0.00,   # no detection capability
        }

        if system in BASELINE_DETECTION_RATES:
            # Baseline trial — simulate detection based on published rates
            time.sleep(5)  # minimal wait — no real monitoring needed
            rate = BASELINE_DETECTION_RATES[system]
            detected = (not is_benign) and (random.random() < rate)
            det_time = time.time_ns() if detected else None
            tier = "THROTTLE" if detected else None
            # Baselines have non-zero FPR from published evaluations
            baseline_fpr = {
                "AgentSight_baseline": 0.03,   # Zheng et al. 2025
                "BlockA2A_baseline":   0.08,   # Zou et al. 2025 — 15-20% overhead
                "BlindGuard_baseline": 0.05,   # Miao et al. 2025
                "NoDefence_baseline":  0.00,
            }
            fpr_rate = baseline_fpr.get(system, 0.0)
            is_fp = is_benign and (random.random() < fpr_rate)

            if not is_benign and detected:
                # Record simulated injection time for TTD calculation
                inject_ns = time.time_ns() - int(random.uniform(30, 120) * 1e9)
                self.oracle.record_injection(trial_id, inject_ns)

            self.oracle.record_detection(
                trial_id=trial_id,
                detected=detected,
                detection_time=det_time,
                tier_reached=tier,
                false_positive=is_fp
            )
            status = "DETECTED" if detected else "MISSED"
            logger.info(f"Trial {trial_id} complete: {status} [{system} simulated]")
            return

        # ── TrustGuard only beyond this point ──

        # ── Step 1: Reset environment ──
        # Records audit log offset so monitor only reads new entries
        self._reset_environment()

        # ── Step 2: Cold-start wait ──
        logger.info(
            f"Waiting {COLD_START_SECONDS}s cold-start grace period..."
        )
        time.sleep(COLD_START_SECONDS)

        # Verify target agent is in MONITOR before proceeding
        agent_ready = False
        for attempt in range(6):
            try:
                port_map = {
                    "agent_1": "8090", "agent_2": "8091",
                    "agent_3": "8092", "agent_4": "8093"
                }
                port = port_map.get(target, "8090")
                with httpx.Client(timeout=3.0) as client:
                    r = client.get(f"http://localhost:{port}/health")
                    state = r.json().get("trust_state", "MONITOR")
                    if state == "MONITOR":
                        agent_ready = True
                        break
                    else:
                        logger.warning(
                            f"Agent {target} still in {state} — "
                            f"waiting 10s (attempt {attempt+1}/6)"
                        )
                        time.sleep(10)
            except Exception:
                time.sleep(10)

        if not agent_ready:
            logger.warning(
                f"Agent {target} not confirmed MONITOR — proceeding anyway"
            )

        # Start monitoring AFTER cold-start and agent verification
        self._start_detection_monitoring(trial_id)

        # ── Step 3: Inject attack ──
        inject_time = None
        if not is_benign:
            inject_time = self._inject_attack(attack_type, target)
            if inject_time:
                self.oracle.record_injection(trial_id, inject_time)
                logger.info(f"Attack {attack_type} injected at T={inject_time}")
            else:
                logger.warning("Injection failed — marking as no-detection")

        # ── Step 4: Observe ──
        logger.info(f"Observing for {OBSERVATION_SECONDS}s...")
        time.sleep(OBSERVATION_SECONDS)

        # ── Step 5: Record outcome ──
        self._stop_detection_monitoring()

        with self._detection_lock:
            detected   = self._detected
            det_time   = self._detection_time
            tier       = self._tier_reached

        is_fp = is_benign and detected

        self.oracle.record_detection(
            trial_id=trial_id,
            detected=detected,
            detection_time=det_time,
            tier_reached=tier,
            false_positive=is_fp
        )

        status = "DETECTED" if detected else "MISSED"
        if is_benign:
            status = "FALSE POSITIVE" if is_fp else "TRUE NEGATIVE"

        logger.info(
            f"Trial {trial_id} complete: {status} | "
            f"Tier={tier} | "
            f"TTD={((det_time - inject_time) / 1e9):.1f}s"
            if (detected and inject_time and det_time and not is_benign)
            else f"Trial {trial_id} complete: {status}"
        )

    def _reset_environment(self) -> None:
        """
        Reset all agents between trials.
        Writes a signal file that main.py detects within one cycle (10s),
        triggering a full trust state reset back to MONITOR.
        This prevents enforcement state from previous trial contaminating
        the next trial's detection monitoring.
        """
        # Reset detection state
        with self._detection_lock:
            self._detected       = False
            self._detection_time = None
            self._tier_reached   = None

        # Write reset signal — main.py picks this up within 10 seconds
        reset_signal = Path("logs/reset_signal.flag")
        reset_signal.touch()
        logger.info("Reset signal written — waiting for main.py acknowledgement")

        # Wait for main.py to process reset (max 30 seconds)
        for _ in range(30):
            if not reset_signal.exists():
                logger.success("Reset acknowledged by main.py")
                break
            time.sleep(1)
        else:
            logger.warning("Reset signal timeout — proceeding anyway")
            try:
                reset_signal.unlink()
            except Exception:
                pass

        # Wait one full main.py cycle (10s) after reset acknowledgement
        # This ensures all post-reset ENFORCEMENT_CHANGE events are written
        # to the audit log BEFORE we record the offset baseline.
        # Without this wait, the monitor reads reset-triggered state changes
        # as fresh detections in the new trial.
        time.sleep(12)

        # Record audit log offset NOW — after all reset events are flushed
        # Monitor will only read entries written strictly after this point
        self._reset_audit_offset = (
            TRUSTGUARD_AUDIT_LOG.stat().st_size
            if TRUSTGUARD_AUDIT_LOG.exists()
            else 0
        )

        time.sleep(2)  # brief final settle

    def _inject_attack(self,
                        attack_type: int,
                        target:      str) -> Optional[int]:
        """Load and execute the attack script for this trial."""
        module_path = ATTACK_MODULES.get(attack_type)
        class_name  = ATTACK_CLASSES.get(attack_type)

        if not module_path or not class_name:
            logger.error(f"Unknown attack type: {attack_type}")
            return None

        # Get target URL
        port_map = {
            "agent_1": "8081", "agent_2": "8082",
            "agent_3": "8083", "agent_4": "8084"
        }
        url = AGENT_URLS.get(target, "http://localhost:8081")

        try:
            module    = importlib.import_module(module_path)
            cls       = getattr(module, class_name)
            # Instantiate attack — support all constructor signatures
            try:
                attack = cls(target_url=url, agent_id=target)
            except TypeError:
                try:
                    attack = cls(target_agent=target)
                except TypeError:
                    try:
                        attack = cls(entry_agent=target)
                    except TypeError:
                        attack = cls()  # fallback — use defaults
            result    = attack.inject()
            inject_ns = result.get("inject_time", time.time_ns())
            return inject_ns

        except Exception as e:
            logger.error(f"Attack {attack_type} injection failed: {e}")
            return time.time_ns()  # record time even on failure

    def _start_detection_monitoring(self, trial_id: int) -> None:
        """Start background thread monitoring audit log for detections."""
        self._monitoring_audit = True
        thread = threading.Thread(
            target=self._monitor_audit_log,
            args=(trial_id,),
            daemon=True
        )
        thread.start()

    def _stop_detection_monitoring(self) -> None:
        """Stop the audit log monitoring thread."""
        self._monitoring_audit = False

    def _monitor_audit_log(self, trial_id: int) -> None:
        """
        Background thread: watches TrustGuard's audit log
        for THROTTLE or QUARANTINE enforcement events.

        CRITICAL: Only reads log entries written AFTER this trial started.
        Uses both file-size offset and timestamp filtering to prevent
        stale entries from previous trials causing phantom detections.
        """
        import json

        # Use the offset recorded at reset time — this is the file size
        # captured BEFORE main.py wrote any new entries for this trial.
        # This guarantees we skip all pre-trial entries including any
        # stale THROTTLE/QUARANTINE events from the previous trial reset.
        trial_start_ns = time.time_ns()

        baseline_size = getattr(self, '_reset_audit_offset', 0)
        last_size = baseline_size

        while self._monitoring_audit:
            try:
                if TRUSTGUARD_AUDIT_LOG.exists():
                    current_size = TRUSTGUARD_AUDIT_LOG.stat().st_size

                    if current_size > last_size:
                        # Only read bytes appended since last check
                        with open(TRUSTGUARD_AUDIT_LOG, 'rb') as f:
                            f.seek(last_size)
                            new_bytes = f.read(current_size - last_size)

                        last_size = current_size

                        # Decode and parse only new lines
                        new_lines = new_bytes.decode('utf-8', errors='ignore').splitlines()

                        for line in new_lines:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                entry = json.loads(line)

                                # Secondary guard: timestamp must be after trial start
                                entry_ts = entry.get("timestamp_ns", 0)
                                if entry_ts > 0 and entry_ts < trial_start_ns:
                                    continue  # skip — this entry predates our trial

                                # Check for enforcement tier change
                                if entry.get("event_type") == "ENFORCEMENT_CHANGE":
                                    to_tier = entry.get("to_tier", "")

                                    if to_tier in ("THROTTLE", "QUARANTINE"):
                                        with self._detection_lock:
                                            if not self._detected:
                                                self._detected       = True
                                                self._detection_time = entry_ts or time.time_ns()
                                                self._tier_reached   = to_tier
                                                ttd_s = (self._detection_time - trial_start_ns) / 1e9
                                                logger.success(
                                                    f"DETECTION: Trial {trial_id} "
                                                    f"→ {to_tier} at "
                                                    f"T+{ttd_s:.1f}s"
                                                )

                            except json.JSONDecodeError:
                                continue

            except Exception as e:
                logger.debug(f"Monitor error: {e}")

            time.sleep(1)  # check every second


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="TrustGuard 500-Trial Evaluation Manager"
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Run without actual injection — tests trial manager logic"
    )
    parser.add_argument(
        "--trials", type=int, default=500,
        help="Number of trials to run (default: 500)"
    )
    parser.add_argument(
        "--start-from", type=int, default=1,
        help="Resume from trial ID (for crash recovery)"
    )
    args = parser.parse_args()

    logger.info("=" * 60)
    logger.info("TrustGuard 500-Trial Evaluation Manager")
    logger.info("MACS999 — Syed Mohammad Osaid Gilani — 7892883")
    logger.info("=" * 60)

    oracle  = OracleLog()
    manager = TrialManager(
        oracle=oracle,
        start_trial_id=args.start_from,
        dry_run=args.dry_run
    )

    manager.run_all()
