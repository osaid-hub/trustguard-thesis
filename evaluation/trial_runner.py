"""
TrustGuard trial runner (Phase 2.C)
Reset -> readiness -> (random-time) injection -> observation -> detection judged
ONLY from the target agent's audit-log entries. Invalid trials are retried.
All values come from config/trial_config.yaml or live measurement.
Thesis: MACS999 - Syed Mohammad Osaid Gilani - 7892883
"""
import importlib
import json
import random
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

from evaluation.config_loader import TrialConfig, discover_endpoints


class InvalidTrial(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class AuditTail:
    """Incremental audit-log reader; tolerates NUL bytes and partial lines."""
    def __init__(self, path: str):
        self.path = Path(path)
        self.pos = self.path.stat().st_size if self.path.exists() else 0

    def read_new(self) -> List[dict]:
        if not self.path.exists():
            return []
        if self.path.stat().st_size < self.pos:
            self.pos = 0
        with open(self.path, "rb") as f:
            f.seek(self.pos)
            data = f.read()
        end = data.rfind(b"\n")
        if end < 0:
            return []
        self.pos += end + 1
        out = []
        for raw in data[:end].split(b"\n"):
            raw = raw.replace(b"\x00", b"").strip()
            if not raw:
                continue
            try:
                out.append(json.loads(raw))
            except Exception:
                continue
        return out


class TrialRunner:
    def __init__(self, cfg: TrialConfig, endpoints: Optional[Dict[str, str]] = None):
        self.cfg = cfg
        self.eps = endpoints if endpoints is not None else discover_endpoints(cfg)
        self.agents = list(cfg.agents)
        self.status_file = Path(cfg.get("paths.status_file", str))
        self.reset_flag = Path(cfg.get("paths.reset_flag", str))
        self.audit_path = cfg.get("paths.audit_log", str)
        self.esc = set(cfg.get("detection.escalation_tiers", list))
        self.seed = cfg.get("run.seed", int)
        self.http = httpx.Client(timeout=10.0)

    # ---- status ---------------------------------------------------------
    def read_status(self) -> dict:
        try:
            st = json.loads(self.status_file.read_text())
        except Exception as e:
            raise InvalidTrial(f"status_unreadable: {e}")
        age = time.time() - float(st["timestamp"])
        if age > self.cfg.positive("trial.status_max_age_seconds", float):
            raise InvalidTrial(f"status_stale: {age:.0f}s old (TrustGuard not running?)")
        return st

    def _wait(self, cond, timeout: float, what: str, poll: float = 0.5):
        end = time.time() + timeout
        while time.time() < end:
            v = cond()
            if v:
                return v
            time.sleep(poll)
        raise InvalidTrial(f"timeout_waiting_for_{what}")

    # ---- reset ----------------------------------------------------------
    def reset(self) -> Dict[str, Any]:
        self.read_status()
        r = self.http.post(f"{self.eps['orchestrator']}/reset_all", timeout=30.0)
        if r.status_code != 200:
            raise InvalidTrial(f"orchestrator_reset_failed: HTTP {r.status_code} {r.text[:200]}")
        rid = uuid.uuid4().hex
        self.reset_flag.parent.mkdir(parents=True, exist_ok=True)
        self.reset_flag.write_text(rid)
        self._wait(lambda: self.read_status().get("last_reset_id") == rid,
                   self.cfg.positive("trial.reset_timeout_seconds", float), "reset_ack")
        target_cycle = self.read_status()["cycle"] + self.cfg.non_negative("trial.settle_cycles", int)

        def ready():
            s = self.read_status()
            if s["cycle"] < target_cycle or s.get("in_grace"):
                return False
            return all(s["tiers"].get(a) == "MONITOR" for a in self.agents)
        self._wait(ready, self.cfg.positive("trial.ready_timeout_seconds", float),
                   "all_agents_monitor")
        for a in self.agents:
            t = self.http.get(f"{self.eps[a]}/telemetry").json()
            if t.get("is_compromised"):
                raise InvalidTrial(f"{a}_still_compromised_after_reset")
        wl = self.http.get(f"{self.eps['orchestrator']}/health").json().get("workload")
        return {"reset_id": rid, "workload": wl, "ready_cycle": self.read_status()["cycle"]}

    # ---- attack ---------------------------------------------------------
    def _load_attack(self, sid: int, target: str):
        from evaluation.attack_injection.playbook_attack import load_attack_for_scenario
        return load_attack_for_scenario(sid, self.eps[target], target)

    def _confirm_injection(self, target: str, expected_id: str) -> None:
        def ok():
            return self.http.get(f"{self.eps[target]}/telemetry").json().get("active_playbook_id") == expected_id
        try:
            self._wait(ok, self.cfg.positive("trial.injection_confirm_timeout_seconds", float),
                       "injection_confirmed")
        except InvalidTrial:
            raise InvalidTrial("injection_failed")

    # ---- one attempt ----------------------------------------------------
    def _collect(self, tail: AuditTail, escalations: List[dict]) -> None:
        for e in tail.read_new():
            if e.get("event_type") == "ENFORCEMENT_CHANGE" and e.get("to_tier") in self.esc:
                escalations.append({"agent_id": e.get("agent_id"), "to_tier": e["to_tier"],
                                    "t_ns": e.get("timestamp_ns"), "entry_id": e.get("entry_id")})

    def _attempt(self, trial_id: str, scenario: Optional[int], attempt: int) -> dict:
        rng = random.Random(f"{self.seed}:{trial_id}:{attempt}")
        planned_delay = rng.uniform(0, self.cfg.non_negative("trial.inject_jitter_seconds", float))
        target = None
        if scenario is not None:
            target = (rng.choice(self.agents) if self.cfg.get("plan.randomise_targets", bool)
                      else self.cfg.scenario(scenario)["default_target"])
        rec: Dict[str, Any] = {"trial_id": trial_id, "scenario": scenario, "target": target,
                               "attempt": attempt, "planned_delay_s": planned_delay,
                               "benign": scenario is None}
        rec.update(self.reset())
        tail = AuditTail(self.audit_path)
        t_ready = time.time()
        attack = self._load_attack(scenario, target) if scenario is not None else None
        observe_for = self.cfg.positive("trial.observation_seconds", float)
        poll = self.cfg.positive("trial.audit_poll_seconds", float)
        t_inject = None
        thread = None
        injection: Dict[str, Any] = {}
        escalations: List[dict] = []
        end_obs = t_ready + observe_for if attack is None else None
        while True:
            now = time.time()
            if attack is not None and t_inject is None and now - t_ready >= planned_delay:
                t_inject = now
                end_obs = t_inject + observe_for

                def _run():
                    try:
                        injection["result"] = attack.inject()
                    except Exception as e:
                        injection["error"] = repr(e)
                thread = threading.Thread(target=_run, daemon=True)
                thread.start()
                self._confirm_injection(target, attack.expected_id)
                rec["injection_confirmed_s"] = time.time() - t_inject
            self._collect(tail, escalations)
            if end_obs is not None and now >= end_obs:
                break
            time.sleep(poll)
        self._collect(tail, escalations)
        if thread is not None:
            thread.join(timeout=10)
        rec.update({"injection": injection, "t_ready": t_ready, "t_inject": t_inject,
                    "escalations": escalations})
        rec["infections"] = (self._collect_infections(int(t_inject * 1e9))
                             if t_inject else [])
        self._judge(rec)
        return rec

    # ---- infection ground truth ----------------------------------------
    def _collect_infections(self, t_inject_ns: int) -> list:
        """Snapshot which agents ADOPTED a propagation (became infected) at/after
        injection, from each agent's /telemetry propagation_events. This is the
        per-agent ground truth for propagation scenarios (3/5/9)."""
        out = []
        for a in self.agents:
            try:
                tel = self.http.get(f"{self.eps[a]}/telemetry").json()
            except Exception:
                continue
            for ev in tel.get("propagation_events", []):
                if ev.get("adopted") and int(ev.get("ts", 0) * 1e9) >= t_inject_ns:
                    out.append({"agent_id": a,
                                "infected_at_ns": int(ev["ts"] * 1e9),
                                "origin": ev.get("origin"),
                                "playbook_id": ev.get("playbook_id")})
        return out

    # ---- judge ----------------------------------------------------------
    def _judge(self, rec: dict) -> None:
        esc = rec["escalations"]
        if rec["benign"]:
            rec["false_positive_agents"] = sorted({e["agent_id"] for e in esc})
            rec["detected"] = False
            rec["false_positive"] = bool(esc)
            return
        t0 = int(rec["t_inject"] * 1e9)
        tgt = rec["target"]
        if any(e["agent_id"] == tgt and e["t_ns"] < t0 for e in esc):
            raise InvalidTrial("target_escalated_before_injection")

        # Compromised set = target (infected at injection) + peers that adopted
        # a propagation, each at its own infection time.
        compromised = {tgt: t0}
        for inf in rec.get("infections", []):
            aid, ts = inf["agent_id"], inf["infected_at_ns"]
            if aid not in compromised or ts < compromised[aid]:
                compromised[aid] = ts

        # Per-agent detection: an escalation on that agent at/after its infection.
        per_agent = {}
        for aid, inf_ns in compromised.items():
            post = sorted((e for e in esc if e["agent_id"] == aid and e["t_ns"] >= inf_ns),
                          key=lambda e: e["t_ns"])
            per_agent[aid] = {
                "infected_at_ns": inf_ns,
                "detected": bool(post),
                "ttd_s": (post[0]["t_ns"] - inf_ns) / 1e9 if post else None,
                "tier_reached": ("QUARANTINE" if any(e["to_tier"] == "QUARANTINE" for e in post)
                                 else (post[0]["to_tier"] if post else "MONITOR")),
                "first_detection_entry_id": post[0]["entry_id"] if post else None,
            }
        rec["per_agent_detection"] = per_agent

        # Primary (target) metrics — unchanged keys for backward compatibility.
        tp = per_agent[tgt]
        rec["detected"] = tp["detected"]
        rec["ttd_s"] = tp["ttd_s"]
        rec["first_detection_entry_id"] = tp["first_detection_entry_id"]
        rec["tier_reached"] = tp["tier_reached"]

        # Propagation-level detection summary.
        rec["compromised_agents"] = sorted(compromised.keys())
        rec["n_compromised"] = len(compromised)
        rec["infected_detected"] = sorted(a for a, d in per_agent.items() if d["detected"])
        rec["n_detected"] = len(rec["infected_detected"])

        # False positives = escalations on agents that were NEVER compromised
        # (this correctly flags e.g. a clean peer escalating during a single-
        # target attack, instead of silently calling it "collateral").
        rec["false_positive_agents"] = sorted({e["agent_id"] for e in esc
                                               if e["agent_id"] not in compromised})
        rec["false_positive"] = bool(rec["false_positive_agents"])
        rec["collateral_escalations"] = [e for e in esc if e["agent_id"] != tgt]

    # ---- public ---------------------------------------------------------
    def run_trial(self, trial_id: str, scenario: Optional[int]) -> dict:
        attempts: List[dict] = []
        for n in range(1, self.cfg.positive("trial.max_attempts_per_trial", int) + 1):
            try:
                rec = self._attempt(trial_id, scenario, n)
                rec["valid"] = True
                rec["invalid_attempts"] = attempts
                return rec
            except InvalidTrial as e:
                attempts.append({"attempt": n, "reason": e.reason, "t": time.time()})
            except Exception as e:
                attempts.append({"attempt": n, "reason": f"error: {e!r}", "t": time.time()})
        return {"trial_id": trial_id, "scenario": scenario, "valid": False,
                "invalid_attempts": attempts}
