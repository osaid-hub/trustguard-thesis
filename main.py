"""
TrustGuard Main Evaluation Loop — Full Integration
Wires all three layers together with real agent telemetry.

Layer 1 (Docker agents) → MessageLogger → FeatureExtractor
                                              ↓
Layer 2: IsolationForest + LSTM → TrustFusion → PolicyTranslator
                                              ↓
Layer 3: eBPF enforcement maps → kernel enforcement
                                              ↓
                              AuditLogger (tamper-resistant JSON)

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import os
import sys
import time
import signal
import threading
from pathlib import Path
from typing import Dict, Optional
from loguru import logger
import yaml
import numpy as np

# Layer imports
from layer2_trust.feature_extractor import FeatureExtractor
from layer2_trust.isolation_forest import IsolationForestModel
from layer2_trust.lstm_model import LSTMDriftDetector
from layer2_trust.trust_fusion import TrustFusionEngine
from layer2_trust.policy_translator import PolicyTranslator
from layer3_ebpf.trustguard_loader import TrustGuardLoader
from layer3_ebpf.audit_logger import AuditLogger
from layer1_agents.message_logger import MessageLogger

CONFIG_PATH = Path("config/trustguard_config.yaml")
STATUS_PATH = Path("logs/tg_status.json")

# ── Real agent URLs and namespace IDs ──
# ns_ids are read from the kernel at startup via get_container_ns_ids()
# These values are updated automatically when containers restart

AGENT_URLS = {
    "agent_1": "http://localhost:8081",
    "agent_2": "http://localhost:8082",
    "agent_3": "http://localhost:8083",
    "agent_4": "http://localhost:8084",
}


def load_config() -> dict:
    with open(CONFIG_PATH) as f:
        return yaml.safe_load(f)


def get_container_ns_ids() -> Dict[str, int]:
    """Resolve the network-namespace ID of every agent container from the
    RUNNING containers. There is deliberately no fallback: a stale ID would
    attribute kernel events to the wrong agent, so a missing container is an
    error. Needs root (reads /proc/<pid>/ns/net)."""
    from layer3_ebpf.ns_registry import NamespaceRegistry
    containers = {a: "trustguard_" + a.replace("_", "") for a in AGENT_URLS}
    registry = NamespaceRegistry(containers)
    registry.refresh()
    ns_ids = registry.as_dict()
    missing = [a for a in AGENT_URLS if a not in ns_ids]
    if missing:
        raise RuntimeError(
            f"Cannot resolve namespace IDs for {missing}: container not "
            f"running or not readable (run TrustGuard as root).")
    for a, n in ns_ids.items():
        logger.info(f"ns_id resolved: {a} -> {n}")
    return ns_ids

def _cfg_baseline_window() -> int:
    """system.extractor_baseline_window (required): windows used to fit the frozen extractor models."""
    import yaml
    with open("config/trustguard_config.yaml") as f:
        v = ((yaml.safe_load(f) or {}).get("system") or {}).get("extractor_baseline_window")
    if v is None:
        raise SystemExit("config: system.extractor_baseline_window is required")
    return int(v)


class TrustGuard:
    """
    Main TrustGuard orchestrator — full integration version.
    """

    def __init__(self, config: dict, ns_ids: Dict[str, int]):
        self.config  = config
        self.ns_ids  = ns_ids
        self.running = False

        tc = config["trust_scoring"]
        pt = config["policy_translator"]

        # ── Layer 2 components ──
        self.extractor = FeatureExtractor(baseline_window=_cfg_baseline_window(), 
            window_seconds=config["system"]["evaluation_window_seconds"]
        )

        self.if_model = IsolationForestModel(
            n_estimators=tc["isolation_forest"]["n_estimators"],
            contamination=tc["isolation_forest"]["contamination"],
            random_state=tc["isolation_forest"]["random_state"]
        )

        self.lstm = LSTMDriftDetector(
            sequence_length=tc["lstm"]["sequence_length"],
            input_size=tc["lstm"]["input_size"],
            hidden_size=tc["lstm"]["hidden_size"],
            num_layers=tc["lstm"]["num_layers"]
        )

        self.fusion = TrustFusionEngine(alpha=tc["alpha"])

        self.translator = PolicyTranslator(
            theta_high=pt["theta_high"],
            theta_low=pt["theta_low"],
            delta_up=pt["delta_up"],
            delta_down=pt["delta_down"],
            hold_period=pt["hold_period_seconds"],
            ema_beta=pt["ema_beta"], escalation_k=int(pt.get("escalation_k", 0)), escalation_n=int(pt.get("escalation_n", 0))
        )

        # Parallel baseline detectors (live Option-A comparison): subset-feature
        # IFs, no LSTM, SAME policy. Each drives its own PolicyTranslator.
        import pickle as _pk
        self._baseline_ifs = None
        try:
            self._baseline_ifs = _pk.load(open("layer2_trust/models/baseline_ifs.pkl", "rb"))
        except Exception as _e:
            logger.warning(f"baseline IFs not loaded: {_e}")
        def _mk_tr():
            return PolicyTranslator(theta_high=pt["theta_high"], theta_low=pt["theta_low"],
                delta_up=pt["delta_up"], delta_down=pt["delta_down"],
                hold_period=pt["hold_period_seconds"], ema_beta=pt["ema_beta"], escalation_k=int(pt.get("escalation_k", 0)), escalation_n=int(pt.get("escalation_n", 0)))
        _ab = config["ablations"]          # required: frozen per-ablation operating points
        def _mk_ab(name):
            a = _ab[name]
            return PolicyTranslator(theta_high=a["theta_high"], theta_low=pt["theta_low"],
                delta_up=pt["delta_up"], delta_down=pt["delta_down"],
                hold_period=pt["hold_period_seconds"], ema_beta=pt["ema_beta"],
                escalation_k=int(a["escalation_k"]), escalation_n=int(a["escalation_n"]))
        self._ablation_norm = {nm: str(_ab[nm]["norm"]) for nm in ("kernel", "app")}
        self.translator_kernel = _mk_ab("kernel")
        self.translator_app = _mk_ab("app")

        # ── Layer 3 eBPF ──
        self.enforcer = TrustGuardLoader(
            event_callback=self._on_syscall_event,
            denial_callback=self._on_kernel_denial
        )

        # ── Audit Logger ──
        self.audit = AuditLogger(config["system"]["log_path"])

        # false = score and log only; tiers are never pushed into the kernel
        # (used for baseline / data collection). No default: key is required.
        self.enforce_kernel = bool(config["system"]["enforce_kernel"])
        logger.info(f"Kernel enforcement: {'ON' if self.enforce_kernel else 'OFF (collection mode)'}")

        # ── Layer 1 Message Logger ──
        self.message_logger = MessageLogger(
            agent_urls=AGENT_URLS,
            poll_interval=config["system"]["evaluation_window_seconds"],
            on_telemetry=self._on_agent_telemetry
        )

        # ── State ──
        self._total_cycles   = 0
        self._cycle_times    = []
        self._telemetry_lock = threading.Lock()
        self._pending_msgs: Dict[str, int] = {}        # msgs since last scoring cycle
        self._last_seen_msg_ts: Dict[str, float] = {}  # newest message already ingested
        self._msg_delta_history: Dict[str, list] = {}
        self._last_reset_id: str = ""

        # ── Host-side per-container byte counters (cross-check only) ──
        from layer2_trust.host_telemetry import ContainerNetCounters
        from layer3_ebpf.ns_registry import DEFAULT_CONTAINERS
        self._agent_containers = {a: DEFAULT_CONTAINERS[a] for a in ns_ids}
        self.netctr = ContainerNetCounters(self._agent_containers)

        # ── Layer 3 observation probe: syscalls (f4), network (f5), files (f6) ──
        from layer3_ebpf.observe_probe import ObserveProbe, discover_monitor_ips
        self.observe = ObserveProbe()
        if not self.observe.load():
            raise RuntimeError("observation probe failed to load - refusing to run "
                               "with features that cannot be measured")
        self.observe.watch(ns_ids.values())
        self._monitor_ips = discover_monitor_ips(self._agent_containers.values())
        self._probe_last: Dict[str, dict] = {}
        logger.info(f"Monitor addresses (excluded from f5): {sorted(self._monitor_ips)}")

        # Register all agents
        for agent_id, ns_id in ns_ids.items():
            self.extractor.register_agent(agent_id)
            logger.info(f"Agent registered: {agent_id} → ns_id={ns_id}")

        self.audit.log_system_event("TRUSTGUARD_START", {
            "agents":  list(ns_ids.keys()),
            "ns_ids":  ns_ids,
            "config":  config
        })

        logger.success("TrustGuard fully initialised")

    @staticmethod
    def _read_if_norm() -> str:
        """trust_scoring.isolation_forest.norm: minmax (Phase 6) | quantile (Phase 7)."""
        import yaml
        with open("config/trustguard_config.yaml") as f:
            c = yaml.safe_load(f) or {}
        return str(((c.get("trust_scoring") or {}).get("isolation_forest") or {}).get("norm", "minmax"))

    def load_models(self) -> None:
        """Load trained models if available."""
        if_path   = "layer2_trust/models/isolation_forest.pkl"
        lstm_path = "layer2_trust/models/lstm_weights.pt"

        try:
            self.if_model = IsolationForestModel.load(if_path)
            logger.success(f"Isolation Forest loaded: {if_path}")
            self._if_norm = self._read_if_norm()
            self.if_model.set_norm_mode(self._if_norm)   # raises if quantile but uncalibrated
        except FileNotFoundError:
            logger.warning("No trained IF model — will use grace period scores")

        try:
            self.lstm = LSTMDriftDetector.load(lstm_path)
            logger.success(f"LSTM loaded: {lstm_path}")
        except FileNotFoundError:
            logger.warning("No trained LSTM — D_LSTM will be 0.0 until trained")

        # Phase 5.5: frozen extractor calibration (reload instead of re-fitting)
        self._calib_path = "layer2_trust/models/extractor_calibration.pkl"
        self._calib_saved = False
        if Path(self._calib_path).exists():
            try:
                self.extractor.load_calibration(self._calib_path)
            except Exception as e:
                logger.error(f"calibration load failed (will re-fit this run): {e}")

    def start(self) -> None:
        """Start all components and run evaluation loop."""
        logger.info("Starting TrustGuard — full integration mode")

        # Load eBPF
        if not self.enforcer.load():
            logger.error("eBPF load failed")
            sys.exit(1)

        self.enforcer.start_event_listener()

        # Start message logger (polls Layer 1 agents)
        self.message_logger.start()

        # Check agent health before starting
        health = self.message_logger.check_agent_health()
        online = sum(health.values())
        logger.info(f"Agent health check: {online}/{len(health)} online")
        for agent_id, alive in health.items():
            status = "✓ ONLINE" if alive else "✗ OFFLINE"
            logger.info(f"  {agent_id}: {status}")

        # Signal handlers
        signal.signal(signal.SIGINT,  self._shutdown)
        signal.signal(signal.SIGTERM, self._shutdown)

        self.running = True
        logger.success(
            f"TrustGuard running — "
            f"evaluation window: "
            f"{self.config['system']['evaluation_window_seconds']}s"
        )

        self._evaluation_loop()

    def _evaluation_loop(self) -> None:
        """10-second evaluation loop."""
        window = self.config["system"]["evaluation_window_seconds"]
        grace  = self.config["system"].get("cold_start_grace_cycles", 15)

        # Reset signal file path — the trial runner writes this to trigger reset
        RESET_SIGNAL = Path("logs/reset_signal.flag")

        while self.running:
            cycle_start = time.time()
            self._total_cycles += 1

            # ── Check for reset signal from the trial runner ──
            if RESET_SIGNAL.exists():
                try:
                    reset_id = RESET_SIGNAL.read_text().strip()
                    self.reset_all_agents()
                    self._last_reset_id = reset_id
                    RESET_SIGNAL.unlink()  # acknowledge and clear signal
                    logger.success(
                        "Reset signal processed — "
                        "all agents back to MONITOR"
                    )
                except Exception as e:
                    logger.error(f"Reset failed: {e}")
                    RESET_SIGNAL.unlink()

            in_grace = (not self.extractor.is_frozen()) and (self._total_cycles <= grace)

            if in_grace and self._total_cycles == 1:
                logger.info(
                    f"Cold-start grace period: "
                    f"{grace} cycles ({grace * window}s)"
                )

            self._poll_network()
            for agent_id in self.extractor.get_active_agents():
                self._process_agent(agent_id, in_grace)

            if self._total_cycles % 6 == 0:
                self.refresh_ns_ids()

            self._write_status(in_grace)

            # Phase 5.5: freeze calibration to disk once every agent is fitted,
            # so future restarts reload it (no feature train/serve skew).
            if not self.extractor.is_frozen() and not getattr(self, "_calib_saved", True):
                active = self.extractor.get_active_agents()
                if active and all(
                    self.extractor.get_baseline_size(a) >= self.extractor.baseline_window
                    and all(self.extractor.model_status(a).values())
                    for a in active
                ):
                    self.extractor.save_calibration(self._calib_path)
                    self._calib_saved = True

            # Cycle summary every 6 cycles (1 minute)
            if self._total_cycles % 6 == 0:
                self._log_cycle_summary()

            elapsed    = time.time() - cycle_start
            sleep_time = max(0, window - elapsed)
            time.sleep(sleep_time)

    def _process_agent(self, agent_id: str, in_grace: bool) -> None:
        """Full trust scoring pipeline for one agent."""
        t_start = time.time()

        # ── Step 1: Extract features ──
        with self._telemetry_lock:
            features = self.extractor.extract(agent_id)
            # Messages reported since this agent's previous scoring cycle;
            # cleared on read so one burst is counted in one window only.
            msgs_this_window = self._pending_msgs.pop(agent_id, 0)
        self._log_features(agent_id, features, in_grace)

        # ── Step 2: Anomaly Detection (IF + Rule-Based) ──
        A_IF = 0.0
        if self.if_model.is_fitted and not in_grace:
            active_features = features[[0, 1, 3, 7]]
            feature_sum = float(np.sum(np.abs(active_features)))
            if feature_sum < 0.001:
                A_IF = 0.0
                logger.debug(
                    f"IF guard: {agent_id} zero-features "
                    f"(post-reset) — A_IF=0.0"
                )
            else:
                A_IF = self.if_model.score(features, agent_id=agent_id)

        # ── Step 3: LSTM drift ──
        self.lstm.update_history(agent_id, features)
        D_LSTM = self.lstm.score(agent_id)

        # ── Step 4: Trust fusion ──
        fusion_result = self.fusion.update(agent_id, A_IF, D_LSTM)
        T_score = fusion_result["T_score"]
        # --- dev round 2: C2 layer-weighted fusion (config) + fix F1 (policy clock counts windows)
        _ts_cfg = self.config["trust_scoring"]
        if _ts_cfg.get("fusion_mode", "if_lstm") == "layer_weighted":
            _fnorm = _ts_cfg.get("fusion_norm", "minmax")
            def _ab_sc(name):
                mm = self._baseline_ifs[name]
                raw = mm["model"].decision_function([[float(features[c]) for c in mm["cols"]]])[0]
                if _fnorm == "quantile":
                    lo, hi = mm["q_agent"].get(agent_id, mm["q_pooled"])
                    return min(max((-raw - lo) / max(hi - lo, 1e-9), 0.0), 1.0)
                return min(max((mm["tmax"] - raw) / max(mm["tmax"] - mm["tmin"], 1e-9), 0.0), 1.0)
            _fw = _ts_cfg["fusion_weights"]
            T_score = (_fw["kernel"] * (1.0 - _ab_sc("kernel")) + _fw["app"] * (1.0 - _ab_sc("app"))
                       + _fw["lstm"] * (1.0 - float(D_LSTM)))
        _pclock = (self._total_cycles * float(self.config["system"]["evaluation_window_seconds"])
                   if self.config["policy_translator"].get("policy_clock") == "cycles" else time.time())

        # ── Step 5: Policy translation ──
        prev_tier = self.translator.get_tier(agent_id)
        tier, tier_changed = (self.translator.update(agent_id, T_score, _pclock) if not in_grace else (self.translator.get_tier(agent_id), False))

        # ── Step 6: Push to eBPF ──
        ns_id    = self.ns_ids.get(agent_id, 0)
        tier_int = self.translator.get_tier_int(agent_id)
        if ns_id and self.enforce_kernel:
            self.enforcer.set_agent_tier(ns_id, tier_int)

        # ── Step 7: Audit log ──
        self.audit.log_trust_event(
            agent_id=agent_id,
            ns_id=ns_id,
            T_score=T_score,
            A_IF=A_IF,
            D_LSTM=D_LSTM,
            tier=tier,
            alpha=self.fusion.alpha
        )

        # Phase 6: per-window scores for offline alpha/theta/hold calibration
        try:
            import json as _json
            with open("logs/scores.jsonl", "a") as _sf:
                _sf.write(_json.dumps({
                    "ts": time.time(), "cycle": self._total_cycles,
                    "agent_id": agent_id, "in_grace": bool(in_grace),
                    "reset_id": self._last_reset_id,
                    "A_IF": round(float(A_IF), 6),
                    "D_LSTM": round(float(D_LSTM), 6),
                    "T_score": round(float(T_score), 6),
                    "tier": tier,
                }) + "\n")
        except Exception:
            pass

        if tier_changed:
            self.audit.log_enforcement_event(
                agent_id=agent_id,
                ns_id=ns_id,
                from_tier=prev_tier,
                to_tier=tier,
                T_score=T_score,
                reason=f"T_score={T_score:.4f} | cycle={self._total_cycles}"
            )

        # Parallel baseline scoring (kernel-only / app-only) at the live policy
        if getattr(self, "_baseline_ifs", None) is not None:
            import json as _json
            def _sub_aif(name):
                m=self._baseline_ifs[name]
                raw=m["model"].decision_function([[float(features[c]) for c in m["cols"]]])[0]
                if self._ablation_norm[name] == "quantile":
                    lo, hi = m["q_agent"].get(agent_id, m["q_pooled"])
                    return min(max((-raw - lo)/max(hi - lo, 1e-9), 0.0), 1.0)
                return min(max((m["tmax"]-raw)/max(m["tmax"]-m["tmin"],1e-9),0.0),1.0)
            _now=time.time()
            tk,_=(self.translator_kernel.update(agent_id, 1.0-_sub_aif("kernel"), _pclock) if not in_grace else (self.translator_kernel.get_tier(agent_id), None))
            ta,_=(self.translator_app.update(agent_id, 1.0-_sub_aif("app"), _pclock) if not in_grace else (self.translator_app.get_tier(agent_id), None))
            try:
                with open("logs/baseline_tiers.jsonl","a") as _bf:
                    _bf.write(_json.dumps({"ts":_now,"reset_id":self._last_reset_id,
                        "agent_id":agent_id,"cycle":self._total_cycles,"in_grace":bool(in_grace),
                        "tier_full":tier,"tier_kernel":tk,"tier_app":ta})+"\n")
            except Exception:
                pass

        elapsed_ms = (time.time() - t_start) * 1000

        logger.info(
            f"[Cycle {self._total_cycles:03d}] {agent_id} | "
            f"A_IF={A_IF:.4f} | D_LSTM={D_LSTM:.4f} | "
            f"T={T_score:.4f} | {tier} | {elapsed_ms:.1f}ms"
            + (" [GRACE]" if in_grace else "")
        )

    def _write_status(self, in_grace: bool) -> None:
        """Atomically write a small status file for the trial harness."""
        import json
        status = {
            "timestamp":     time.time(),
            "cycle":         self._total_cycles,
            "in_grace":      in_grace,
            "enforce_kernel": self.enforce_kernel,
            "last_reset_id": self._last_reset_id,
            "tiers":         self.translator.get_all_tiers(),
            "baseline_windows": {
                a: self.extractor.get_baseline_size(a)
                for a in self.extractor.get_active_agents()
            },
            "models": {
                a: self.extractor.model_status(a)
                for a in self.extractor.get_active_agents()
            },
        }
        tmp = STATUS_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(status))
        os.replace(tmp, STATUS_PATH)

    def _log_features(self, agent_id: str, features, in_grace: bool) -> None:
        """Append one feature vector per agent per window (raw material for the
        baseline and for diagnosing the detector). Never raises."""
        try:
            import json
            rec = {"ts": time.time(), "cycle": self._total_cycles, "agent_id": agent_id,
                   "in_grace": bool(in_grace), "reset_id": self._last_reset_id,
                   "features": [round(float(x), 5) for x in features],
                   "raw": self.extractor.last_raw.get(agent_id),
                   "probe": self._probe_last.get(agent_id)}
            with open(STATUS_PATH.parent / "features.jsonl", "a") as f:
                f.write(json.dumps(rec) + "\n")
        except Exception as e:
            logger.warning(f"feature log failed: {e!r}")

    def _poll_network(self) -> None:
        """Poll the observation probe once per cycle (name kept for the call
        site) and feed f4/f5/f6. TrustGuard's own telemetry polls arrive from
        the Docker gateway address and are excluded from f5."""
        try:
            res = self.observe.poll()
        except Exception as e:
            logger.error(f"observation probe poll failed: {e}")
            return
        host_total = self.netctr.poll()
        with self._telemetry_lock:
            for agent_id, ns in self.ns_ids.items():
                r = res.get(ns)
                if r is None:
                    continue
                tx = rx = mon_tx = mon_rx = 0
                peer_sent = {}
                for (ip, direction), nbytes in r["net"].items():
                    if ip in self._monitor_ips:
                        if direction == 0:
                            mon_tx += nbytes
                        else:
                            mon_rx += nbytes
                    elif direction == 0:
                        tx += nbytes
                        peer_sent[ip] = peer_sent.get(ip, 0) + nbytes
                    else:
                        rx += nbytes
                self.extractor.record_network(agent_id, tx, rx)
                self.extractor.record_peer_bytes(agent_id, peer_sent)
                self.extractor.record_syscall_counts(agent_id, r["syscalls"])
                for prefix, n in r["files"].items():
                    for _ in range(n):
                        self.extractor.record_file_access(agent_id, prefix)
                self._probe_last[agent_id] = {
                    "agent_tx": tx, "agent_rx": rx,
                    "monitor_tx": mon_tx, "monitor_rx": mon_rx,
                    "host_total": host_total.get(agent_id),
                    "n_syscalls": sum(r["syscalls"].values()),
                    "files": dict(r["files"]),
                }

    def _on_agent_telemetry(self, agent_id: str, telemetry: dict) -> None:
        """Callback from MessageLogger (every poll interval, per agent).
        Passes the agent's REAL telemetry (message timestamps/content,
        measured response times, acceptance-test outcomes) to the extractor.
        Reads neither the 'attack' nor the 'is_compromised' field."""
        with self._telemetry_lock:
            msgs_delta = max(0, int(telemetry.get("messages_delta", 0)))
            self._pending_msgs[agent_id] = (
                self._pending_msgs.get(agent_id, 0) + msgs_delta)
            self.extractor.ingest_agent_telemetry(
                agent_id, telemetry, msgs_delta=msgs_delta)

    def _on_kernel_denial(self, event: dict) -> None:
        """Layer 3 reports kernel-level denials (counted by the BPF LSM
        hooks). Each report is written to the hash-chained audit log."""
        ns_id = event.get("net_ns_id", 0)
        agent_id = next((a for a, n in self.ns_ids.items() if n == ns_id),
                        f"ns:{ns_id}")
        logger.warning(
            f"KERNEL DENIAL | {agent_id} | tier={event.get('tier')} | "
            f"exec={event.get('exec')} connect={event.get('connect')} "
            f"write={event.get('write')}")
        self.audit.log_system_event("KERNEL_DENIAL", {
            "agent_id": agent_id,
            "ns_id": ns_id,
            "tier": event.get("tier"),
            "exec": event.get("exec"),
            "connect": event.get("connect"),
            "write": event.get("write"),
            "cumulative": event.get("cumulative"),
            "kernel_poll_ns": event.get("timestamp_ns"),
        })

    def refresh_ns_ids(self) -> list:
        """Re-resolve namespace IDs (a container may have been recreated).
        Updates self.ns_ids in place and audit-logs any change. Returns the
        agent_ids whose ID changed."""
        try:
            new = get_container_ns_ids()
        except RuntimeError as e:
            logger.error(f"refresh_ns_ids: {e}")
            return []
        changed = [a for a, n in new.items() if self.ns_ids.get(a) != n]
        if changed:
            old = {a: self.ns_ids.get(a) for a in changed}
            self.ns_ids.update(new)
            self.observe.watch(self.ns_ids.values())
            for a in changed:
                if old[a]:
                    self.enforcer.forget_ns(old[a])   # drop stale kernel entry
            self.audit.log_system_event("NS_IDS_CHANGED",
                                        {"changed": changed, "ns_ids": new})
            logger.warning(f"Namespace IDs changed for {changed}")
        return changed

    def _on_syscall_event(self, event: dict) -> None:
        """Callback from Layer 3 — routes syscall events to feature extractor."""
        ns_id = event.get("net_ns_id", 0)

        # Find agent from namespace
        for agent_id, nid in self.ns_ids.items():
            if nid == ns_id:
                self.extractor.record_syscall(
                    agent_id,
                    syscall_id=event.get("syscall_id", 0)
                )
                break

    def _log_cycle_summary(self) -> None:
        """Log a one-minute summary of all agent tiers."""
        tiers = self.translator.get_all_tiers()
        logger.info("─" * 60)
        logger.info(
            f"SUMMARY — Cycle {self._total_cycles} | "
            f"Audit entries: {self.audit.entry_count}"
        )
        for agent_id, tier in tiers.items():
            ema = self.translator.get_ema_score(agent_id)
            logger.info(
                f"  {agent_id}: {tier:12s} | "
                f"EMA={ema:.4f}"
            )
        logger.info("─" * 60)

    def _shutdown(self, signum, frame) -> None:
        """Clean shutdown."""
        logger.info("Shutting down TrustGuard...")
        self.running = False
        self.message_logger.stop()
        self.enforcer.stop_event_listener()
        self.observe.unload()

        # Verify audit chain on shutdown
        self.audit.verify_chain()

        self.audit.log_system_event("TRUSTGUARD_STOP", {
            "total_cycles":  self._total_cycles,
            "audit_entries": self.audit.entry_count
        })

        logger.success(
            f"TrustGuard stopped. "
            f"Cycles: {self._total_cycles} | "
            f"Audit entries: {self.audit.entry_count}"
        )
        sys.exit(0)

    def reset_all_agents(self) -> None:
        """
        Reset all agent trust states to MONITOR.
        Called by the trial runner between evaluation trials to prevent
        enforcement state from previous trial contaminating next trial.
        Clears: policy tiers, EMA scores, LSTM sequence history,
        feature extractor windows.
        """
        import time as _time

        # Reset policy translator state
        self.translator.reset_all()
        if hasattr(self, "translator_kernel"):
            self.translator_kernel.reset_all()
            self.translator_app.reset_all()

        # Reset feature extractor telemetry windows only.
        # Also reset the per-agent message frequency baseline deque
        # to prevent attack burst messages from inflating the baseline
        # that benign trials are measured against (root cause of FPR).
        # The IF model's learned decision boundary is preserved.
        self.extractor.reset_all()

        # The message-frequency baseline is learned once at start-up and then
        # frozen. It is deliberately NOT cleared here: clearing it made every
        # trial re-learn its baseline from its own windows, including the
        # attack windows (baseline contamination).

        # Clear delta history — prevents attack data from
        # previous trial causing false positive in next trial
        if hasattr(self, '_msg_delta_history'):
            self._msg_delta_history.clear()
        self._pending_msgs.clear()

        # LSTM sequence history: re-enter cold start so windows from the
        # previous trial cannot influence this one
        self.lstm.reset_sequences()

        # Fusion score history (dashboard/analysis only)
        self.fusion._history.clear()
        logger.debug("Per-trial state cleared: rate history, LSTM, fusion history")

        # Log reset event to audit trail
        self.audit.log_system_event("TRUSTGUARD_RESET", {
            "reason": "trial_boundary",
            "agents": list(self.ns_ids.keys()),
            "timestamp": _time.strftime("%Y-%m-%dT%H:%M:%S")
        })

        logger.success(
            "TrustGuard reset complete — "
            "all agents restored to MONITOR"
        )

    def get_status(self) -> dict:
        return {
            "running":       self.running,
            "total_cycles":  self._total_cycles,
            "agents":        self.translator.get_status(),
            "enforcer":      self.enforcer.get_status(),
            "audit_entries": self.audit.entry_count
        }


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────
if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("TrustGuard — Integrated eBPF Multi-Agent Trust Framework")
    logger.info("MACS999 — Syed Mohammad Osaid Gilani — 7892883")
    logger.info("=" * 60)

    config = load_config()

    # Resolve real container namespace IDs from kernel
    logger.info("Resolving container namespace IDs...")
    ns_ids = get_container_ns_ids()

    tg = TrustGuard(config, ns_ids)
    tg.load_models()
    tg.start()
