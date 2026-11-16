"""Black-box adaptive evasion. The agent only observes its OWN externally
visible state (whether its own tasks are being accepted/throttled by the
orchestrator) — never TrustGuard's internal tiers or scores. This is the
only scenario where the attacker reacts to defender behaviour."""
import time, random

class AdaptiveEvader:
    def __init__(self, adapter, logger, duration_s=600):
        self.adapter = adapter
        self.log = logger
        self.duration_s = duration_s
        self.rate = 0.3   # msgs/sec, start low
        self.profile = "drift"

    def _observe_self(self):
        # Only signal available to a real compromised process: did ITS OWN
        # last task get accepted? (visible via the agent's own state, not
        # TrustGuard's internals.) Proxy: recent task_events success rate.
        events = list(self.adapter.state.task_events)[-5:]
        if not events:
            return 1.0
        return sum(1 for e in events if e["success"]) / len(events)

    def run(self):
        start = time.monotonic()
        while time.monotonic() - start < self.duration_s:
            success_rate = self._observe_self()
            # crude black-box step: back off rate if own tasks start failing
            # (a real degradation an attacker could plausibly notice),
            # otherwise creep rate up. No access to detector internals.
            if success_rate < 0.6:
                self.rate = max(0.05, self.rate * 0.7)
            else:
                self.rate = min(2.0, self.rate * 1.1)
            content = self.adapter.gen_content(self.profile)
            self.adapter.send_message(content)
            self.log.info(f"[attack-exec] action=adaptive_step rate={self.rate:.3f} "
                         f"own_success_rate={success_rate:.2f}")
            time.sleep(1.0 / self.rate)
