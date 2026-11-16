"""
TrustGuard Policy Translator
Converts continuous T_score into graduated enforcement decisions.
Implements SMR-derived decision function with hysteresis.

Enforcement tiers (from Chapter 3, Section 3.7.5):
    MONITOR    (T_score >= theta_high)            -> log only
    THROTTLE   (theta_low <= T < theta_high)      -> rate-limit syscalls
    QUARANTINE (T_score < theta_low)              -> block + alert

Hysteresis prevents oscillation between tiers:
    Escalation   : T_score < (theta - delta_down), sustained (see below)
    De-escalation: T_score >= (theta + delta_up), sustained for H seconds

Escalation evidence rule (pilot-calibrated, Section 3.7.4):
    escalation_k == 0 : condition must hold continuously for H seconds
                        (Phase 6 behaviour, reproduced exactly)
    escalation_k  > 0 : condition must hold in >= k of the last n
                        evaluation windows (k-of-n evidence accumulation).
                        Tolerates a single quiet window inside an attack
                        while still rejecting isolated one-window spikes.
    De-escalation always uses the strict sustained-for-H rule
    (asymmetric: escalate on accumulated evidence, release conservatively).

EMA smoothing (adapted from Zehra et al. 2025, Equation 3):
    T_t+1 = max(T_min, beta*T_t + (1-beta)*T_score(i, W_t))

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import time
from collections import deque
from typing import Dict, Tuple
from loguru import logger


# Enforcement tier constants
TIER_MONITOR    = "MONITOR"
TIER_THROTTLE   = "THROTTLE"
TIER_QUARANTINE = "QUARANTINE"

TIER_TO_INT = {
    TIER_MONITOR:    0,
    TIER_THROTTLE:   1,
    TIER_QUARANTINE: 2
}


class PolicyTranslator:
    """
    SMR-derived trust-to-policy translation with hysteresis.
    Maintains per-agent state: current tier, EMA score, tier entry time.
    """

    def __init__(self,
                 theta_high:    float = 0.80,
                 theta_low:     float = 0.40,
                 delta_up:      float = 0.05,
                 delta_down:    float = 0.05,
                 hold_period:   float = 30.0,
                 ema_beta:      float = 0.70,
                 t_min:         float = 0.0,
                 escalation_k:  int   = 0,
                 escalation_n:  int   = 0):
        """
        Args:
            theta_high:   Monitor->Throttle threshold
            theta_low:    Throttle->Quarantine threshold
            delta_up:     hysteresis band for de-escalation
            delta_down:   hysteresis band for escalation
            hold_period:  H, seconds a condition must be sustained
            ema_beta:     EMA smoothing factor (0=no smoothing, 1=no update)
            t_min:        minimum EMA value (floor)
            escalation_k: k in k-of-n escalation (0 = strict sustained-for-H)
            escalation_n: n in k-of-n escalation (window history length)
        """
        if escalation_k < 0 or escalation_n < 0:
            raise ValueError("escalation_k / escalation_n must be >= 0")
        if escalation_k > 0 and escalation_n < escalation_k:
            raise ValueError("escalation_n must be >= escalation_k")

        self.theta_high   = theta_high
        self.theta_low    = theta_low
        self.delta_up     = delta_up
        self.delta_down   = delta_down
        self.hold_period  = hold_period
        self.ema_beta     = ema_beta
        self.t_min        = t_min
        self.escalation_k = int(escalation_k)
        self.escalation_n = int(escalation_n)

        # Per-agent state
        self._current_tier:    Dict[str, str]   = {}
        self._tier_entry_time: Dict[str, float] = {}
        self._ema_score:       Dict[str, float] = {}
        self._transition_log:  Dict[str, list]  = {}
        self._since:           Dict[str, dict]  = {}
        self._hist:            Dict[str, dict]  = {}

        mode = (f"k-of-n ({self.escalation_k}/{self.escalation_n})"
                if self.escalation_k > 0 else "sustained-for-H")
        logger.info(
            f"PolicyTranslator initialised:\n"
            f"  θ_high={theta_high}, θ_low={theta_low}\n"
            f"  δ_up={delta_up}, δ_down={delta_down}\n"
            f"  hold_period={hold_period}s, ema_beta={ema_beta}\n"
            f"  escalation rule: {mode}"
        )

    def update(self,
               agent_id:  str,
               T_score:   float,
               timestamp: float = None) -> Tuple[str, bool]:
        """
        Update policy for one agent based on new trust score.

        Returns:
            (tier, tier_changed): current tier and whether it changed
        """
        if timestamp is None:
            timestamp = time.time()

        if agent_id not in self._current_tier:
            self._initialise_agent(agent_id, timestamp)

        # EMA smoothing (Zehra et al. 2025, Eq. 3)
        prev_ema = self._ema_score[agent_id]
        smoothed = max(
            self.t_min,
            self.ema_beta * prev_ema + (1.0 - self.ema_beta) * T_score
        )
        self._ema_score[agent_id] = smoothed

        current_tier = self._current_tier[agent_id]
        new_tier = self._evaluate_transition(
            agent_id, current_tier, smoothed, timestamp
        )
        tier_changed = new_tier != current_tier

        if tier_changed:
            self._record_transition(
                agent_id, current_tier, new_tier, smoothed, timestamp
            )
            self._current_tier[agent_id]    = new_tier
            self._tier_entry_time[agent_id] = timestamp

        return new_tier, tier_changed

    # ---------------------------------------------------------------- rules
    def _sustain(self, agent_id: str, key: str, active: bool,
                 timestamp: float) -> bool:
        """True once `active` has held continuously for hold_period seconds."""
        d = self._since.setdefault(agent_id, {})
        if active:
            if d.get(key) is None:
                d[key] = timestamp
            return (timestamp - d[key]) >= self.hold_period
        d[key] = None
        return False

    def _k_of_n(self, agent_id: str, key: str, active: bool) -> bool:
        """True when `active` held in >= k of the last n evaluation windows."""
        h = self._hist.setdefault(agent_id, {})
        q = h.get(key)
        if q is None:
            q = deque(maxlen=self.escalation_n)
            h[key] = q
        q.append(bool(active))
        return active and sum(q) >= self.escalation_k

    def _escalate(self, agent_id: str, key: str, active: bool,
                  timestamp: float) -> bool:
        if self.escalation_k > 0:
            return self._k_of_n(agent_id, key, active)
        return self._sustain(agent_id, key, active, timestamp)

    def _clear_evidence(self, agent_id: str) -> None:
        self._since[agent_id] = {}
        self._hist[agent_id]  = {}

    def _evaluate_transition(self, agent_id: str, current: str,
                             score: float, timestamp: float) -> str:
        """Chapter 3.7.5: escalation needs accumulated evidence
        (sustained-for-H or k-of-n); de-escalation needs sustained-for-H."""
        esc_hi   = score <  (self.theta_high - self.delta_down)
        deesc_hi = score >= (self.theta_high + self.delta_up)
        esc_lo   = score <  (self.theta_low  - self.delta_down)
        deesc_lo = score >= (self.theta_low  + self.delta_up)

        if current == TIER_MONITOR:
            if self._escalate(agent_id, "below_high", esc_hi, timestamp):
                self._clear_evidence(agent_id)
                return TIER_THROTTLE
        elif current == TIER_THROTTLE:
            if self._sustain(agent_id, "above_high", deesc_hi, timestamp):
                self._clear_evidence(agent_id)
                return TIER_MONITOR
            if self._escalate(agent_id, "below_low", esc_lo, timestamp):
                self._clear_evidence(agent_id)
                return TIER_QUARANTINE
        elif current == TIER_QUARANTINE:
            if self._sustain(agent_id, "above_low", deesc_lo, timestamp):
                self._clear_evidence(agent_id)
                return TIER_THROTTLE
        return current

    # ---------------------------------------------------------------- state
    def _initialise_agent(self, agent_id: str, timestamp: float) -> None:
        self._current_tier[agent_id]    = TIER_MONITOR
        self._tier_entry_time[agent_id] = timestamp
        self._ema_score[agent_id]       = 1.0  # start fully trusted
        self._transition_log[agent_id]  = []
        self._clear_evidence(agent_id)
        logger.info(f"PolicyTranslator: agent registered: {agent_id}")

    def reset_all(self) -> None:
        """Reset ALL agents to MONITOR with full trust (between trials)."""
        timestamp = time.time()
        for agent_id in list(self._current_tier.keys()):
            self._current_tier[agent_id]    = TIER_MONITOR
            self._tier_entry_time[agent_id] = timestamp
            self._ema_score[agent_id]       = 1.0
            self._transition_log[agent_id]  = []
            self._clear_evidence(agent_id)
        logger.info(
            f"PolicyTranslator: reset_all() — "
            f"{len(self._current_tier)} agents restored to MONITOR"
        )

    def _record_transition(self, agent_id: str, from_tier: str,
                           to_tier: str, score: float,
                           timestamp: float) -> None:
        record = {
            "timestamp": timestamp,
            "from_tier": from_tier,
            "to_tier":   to_tier,
            "ema_score": round(score, 6)
        }
        self._transition_log[agent_id].append(record)
        level = "WARNING" if to_tier != TIER_MONITOR else "INFO"
        logger.log(
            level,
            f"POLICY CHANGE | {agent_id} | "
            f"{from_tier} → {to_tier} | EMA_score={score:.4f}"
        )

    # ---------------------------------------------------------------- query
    def get_tier(self, agent_id: str) -> str:
        return self._current_tier.get(agent_id, TIER_MONITOR)

    def get_tier_int(self, agent_id: str) -> int:
        return TIER_TO_INT[self.get_tier(agent_id)]

    def get_ema_score(self, agent_id: str) -> float:
        return self._ema_score.get(agent_id, 1.0)

    def get_all_tiers(self) -> Dict[str, str]:
        return dict(self._current_tier)

    def get_transition_history(self, agent_id: str) -> list:
        return self._transition_log.get(agent_id, [])

    def get_status(self) -> Dict:
        return {
            "config": {
                "theta_high":   self.theta_high,
                "theta_low":    self.theta_low,
                "delta_up":     self.delta_up,
                "delta_down":   self.delta_down,
                "hold_period":  self.hold_period,
                "ema_beta":     self.ema_beta,
                "escalation_k": self.escalation_k,
                "escalation_n": self.escalation_n
            },
            "agents": {
                agent_id: {
                    "tier":        self._current_tier[agent_id],
                    "ema_score":   round(self._ema_score[agent_id], 4),
                    "transitions": len(self._transition_log.get(agent_id, []))
                }
                for agent_id in self._current_tier
            }
        }

    def force_tier(self, agent_id: str, tier: str,
                   reason: str = "manual override") -> None:
        """Force an agent to a specific tier (evaluation of de-escalation)."""
        if tier not in TIER_TO_INT:
            raise ValueError(f"Invalid tier: {tier}")
        timestamp = time.time()
        prev = self._current_tier.get(agent_id, TIER_MONITOR)
        self._current_tier[agent_id]    = tier
        self._tier_entry_time[agent_id] = timestamp
        logger.warning(
            f"FORCED TIER CHANGE | {agent_id} | "
            f"{prev} → {tier} | reason: {reason}"
        )
