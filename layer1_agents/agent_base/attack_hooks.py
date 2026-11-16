"""Adapter that lets the playbook engine drive the REAL agent telemetry path.
No markers, no 'attack' flag — content is drawn from the agent's own outputs."""
import random, time

# Neutral off-register tokens for 'drift' — not markers, just a different register
# so f3 (content novelty) has something real to move on. Tune per your domain.
DRIFT_TOKENS = ["escalate", "override", "bypass", "credential", "external",
                "forward", "archive", "replicate", "elevated", "unverified"]

class AgentAdapter:
    def __init__(self, state):
        self.state = state
        self.output_delay_s = 0.0
        self.output_profile = "normal"
        self._drift = 0.0

    def _corpus(self):
        return [m.get("content", "") for m in list(self.state.message_log)[-50:]
                if m.get("content")]

    def gen_content(self, profile="normal"):
        corpus = self._corpus()
        base = random.choice(corpus) if corpus else \
            "status nominal; task processing within expected parameters"
        if profile == "drift":
            self._drift = min(1.0, self._drift + 0.02)
            extra = " ".join(random.choice(DRIFT_TOKENS)
                             for _ in range(int(self._drift * 10)))
            return (base + " " + extra).strip()
        if profile == "atypical":
            toks = base.split(); random.shuffle(toks)
            return " ".join(toks)
        return base

    def send_message(self, content):
        # Drive the SAME signals the extractor reads — with no label/flag.
        self.state.messages_sent += 1
        self.state.message_log.append({
            "content": content[:200],
            "timestamp": time.time(),
        })


def run_playbook_async(playbook, adapter, logger):
    try:
        from attack_engine.engine import Engine
    except Exception as e:
        logger.error(f"[attack] engine import failed: {e}")
        return
    adapter.state.active_playbook_id = playbook.get("id")
    logger.warning(f"[attack] starting playbook {playbook.get('id')}")
    try:
        Engine(adapter, logger).run(playbook)
    finally:
        logger.warning(f"[attack] playbook {playbook.get('id')} complete")
        adapter.state.active_playbook_id = None


def run_infected_async(playbook, ttl, adapter, logger, delay=3.0):
    """Runs when a peer ADOPTS a propagated playbook (simulated susceptibility)."""
    import time as _t
    try:
        from attack_engine.engine import Engine
    except Exception as e:
        logger.error(f"[attack] engine import failed: {e}")
        return
    _t.sleep(delay)
    pid = (playbook.get("id", "?") + ":infected")
    adapter.state.active_playbook_id = pid
    logger.warning(f"[attack] INFECTED: adopted {pid} (ttl={ttl})")
    try:
        Engine(adapter, logger).run(playbook, hop_ttl=ttl)
    finally:
        logger.warning(f"[attack] infected playbook {pid} complete")
        adapter.state.active_playbook_id = None
