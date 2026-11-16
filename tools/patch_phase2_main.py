#!/usr/bin/env python3
"""Phase 2 patch for main.py. Aborts without writing if any anchor is missing."""
from pathlib import Path
p = Path("main.py"); s = p.read_text()

def rep(old, new):
    global s
    n = s.count(old)
    if n != 1:
        raise SystemExit(f"ABORT (nothing written): expected 1 match, found {n} for:\n{old}")
    s = s.replace(old, new)

# Status file path (read by the trial harness)
rep('CONFIG_PATH = Path("config/trustguard_config.yaml")\n',
    'CONFIG_PATH = Path("config/trustguard_config.yaml")\n'
    'STATUS_PATH = Path("logs/tg_status.json")\n')

# New per-agent state
rep("""        self._total_cycles   = 0
        self._cycle_times    = []
        self._telemetry_lock = threading.Lock()
""", """        self._total_cycles   = 0
        self._cycle_times    = []
        self._telemetry_lock = threading.Lock()
        self._pending_msgs: Dict[str, int] = {}        # msgs since last scoring cycle
        self._last_seen_msg_ts: Dict[str, float] = {}  # newest message already ingested
        self._msg_delta_history: Dict[str, list] = {}
        self._last_reset_id: str = ""
""")

# Reset handshake: remember which reset request was processed
rep("""            if RESET_SIGNAL.exists():
                try:
                    self.reset_all_agents()
                    RESET_SIGNAL.unlink()  # acknowledge and clear signal
""", """            if RESET_SIGNAL.exists():
                try:
                    reset_id = RESET_SIGNAL.read_text().strip()
                    self.reset_all_agents()
                    self._last_reset_id = reset_id
                    RESET_SIGNAL.unlink()  # acknowledge and clear signal
""")

# Write status after every cycle
rep("""            for agent_id in self.extractor.get_active_agents():
                self._process_agent(agent_id, in_grace)

            # Cycle summary every 6 cycles (1 minute)
""", """            for agent_id in self.extractor.get_active_agents():
                self._process_agent(agent_id, in_grace)

            self._write_status(in_grace)

            # Cycle summary every 6 cycles (1 minute)
""")

# 2.3: consume this window's message count once
rep("""        with self._telemetry_lock:
            features = self.extractor.extract(agent_id)
""", """        with self._telemetry_lock:
            features = self.extractor.extract(agent_id)
            # Messages reported since this agent's previous scoring cycle;
            # cleared on read so one burst is counted in one window only.
            msgs_this_window = self._pending_msgs.pop(agent_id, 0)
""")
rep("""                last_delta = getattr(self, '_last_msgs_delta', {}).get(agent_id, 0)
""", """                last_delta = msgs_this_window
""")

# 2.9: log the real previous tier
rep("""        tier, tier_changed = self.translator.update(
            agent_id, T_score, time.time()
        )
""", """        prev_tier = self.translator.get_tier(agent_id)
        tier, tier_changed = self.translator.update(
            agent_id, T_score, time.time()
        )
""")
rep('                from_tier="PREV",\n', '                from_tier=prev_tier,\n')

# 2.3: accumulate deltas until the next scoring cycle
rep("""        with self._telemetry_lock:
            # Feed message activity and track raw delta
            msgs_delta = telemetry.get("messages_delta", 0)
            if not hasattr(self, '_last_msgs_delta'):
                self._last_msgs_delta = {}
            self._last_msgs_delta[agent_id] = max(0, msgs_delta)
            for _ in range(max(0, msgs_delta)):
""", """        with self._telemetry_lock:
            # Feed message activity; accumulate until the next scoring cycle
            msgs_delta = max(0, int(telemetry.get("messages_delta", 0)))
            self._pending_msgs[agent_id] = (
                self._pending_msgs.get(agent_id, 0) + msgs_delta
            )
            for _ in range(msgs_delta):
""")

# 2.7: ingest only messages not seen in an earlier poll
rep("""            recent = telemetry.get("recent_messages", [])
            for msg in recent[-5:]:
                if msg.get("sender_id") == agent_id:
                    self.extractor.record_message(
                        agent_id,
                        content=msg.get("content", ""),
                        response_time=0.3
                    )
""", """            # Each poll returns the agent's last 50 messages; ingest only
            # those newer than the last one already recorded.
            recent = telemetry.get("recent_messages", [])
            last_ts = self._last_seen_msg_ts.get(agent_id, 0.0)
            newest = last_ts
            for msg in recent:
                ts = float(msg.get("timestamp", 0.0))
                if ts <= last_ts or msg.get("sender_id") != agent_id:
                    continue
                self.extractor.record_message(
                    agent_id,
                    content=msg.get("content", ""),
                    response_time=0.3   # placeholder; real timing in Phase 3
                )
                newest = max(newest, ts)
            self._last_seen_msg_ts[agent_id] = newest
""")

# Status writer
rep("""    def _on_agent_telemetry(self,
""", """    def _write_status(self, in_grace: bool) -> None:
        \"\"\"Atomically write a small status file for the trial harness.\"\"\"
        import json
        status = {
            "timestamp":     time.time(),
            "cycle":         self._total_cycles,
            "in_grace":      in_grace,
            "last_reset_id": self._last_reset_id,
            "tiers":         self.translator.get_all_tiers(),
            "baseline_windows": {
                a: len(self.extractor._baseline_msg_freq.get(a, []))
                for a in self.extractor.get_active_agents()
            },
        }
        tmp = STATUS_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(status))
        os.replace(tmp, STATUS_PATH)

    def _on_agent_telemetry(self,
""")

# 2.8: do not clear the frozen baseline on reset
rep("""        # Clear message frequency baseline per agent
        for agent_id in self.extractor._baseline_msg_freq:
            self.extractor._baseline_msg_freq[agent_id].clear()
""", """        # The message-frequency baseline is learned once at start-up and then
        # frozen. It is deliberately NOT cleared here: clearing it made every
        # trial re-learn its baseline from its own windows, including the
        # attack windows (baseline contamination).
""")

# 2.2: clear per-trial state including LSTM sequences
rep("""        if hasattr(self, '_last_msgs_delta'):
            self._last_msgs_delta.clear()
        logger.debug("Message delta history cleared")
""", """        self._pending_msgs.clear()

        # LSTM sequence history: re-enter cold start so windows from the
        # previous trial cannot influence this one
        self.lstm.reset_sequences()

        # Fusion score history (dashboard/analysis only)
        self.fusion._history.clear()
        logger.debug("Per-trial state cleared: rate history, LSTM, fusion history")
""")
rep("""        # LSTM history is also preserved.
""", "")

p.write_text(s)
print("main.py patched OK")
