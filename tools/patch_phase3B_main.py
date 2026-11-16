#!/usr/bin/env python3
"""Phase 3.B patch for main.py: feed REAL telemetry to the new feature extractor.
Anchored; aborts without writing if any anchor is missing or ambiguous."""
import sys

path = sys.argv[1]
src = open(path, newline="").read()
crlf = "\r\n" in src
s = src.replace("\r\n", "\n")


def once(text, old, new, label):
    n = text.count(old)
    if n != 1:
        sys.exit(f"ABORT [{label}]: anchor matched {n} times (need 1); nothing written.\n{old}")
    return text.replace(old, new)


# 1. network counters object (container names from the registry defaults)
s = once(s, "        # Register all agents\n        for agent_id, ns_id in ns_ids.items():\n",
"""        # ── Host-side per-container network byte counters (f5) ──
        from layer2_trust.host_telemetry import ContainerNetCounters
        from layer3_ebpf.ns_registry import DEFAULT_CONTAINERS
        self.netctr = ContainerNetCounters(
            {a: DEFAULT_CONTAINERS[a] for a in ns_ids})

        # Register all agents
        for agent_id, ns_id in ns_ids.items():
""", "netctr")

# 2. poll the counters once per cycle, before scoring
s = once(s, "            for agent_id in self.extractor.get_active_agents():\n                self._process_agent(agent_id, in_grace)\n",
"""            self._poll_network()
            for agent_id in self.extractor.get_active_agents():
                self._process_agent(agent_id, in_grace)
""", "poll")

# 3. replace _on_agent_telemetry wholesale
start = s.find("    def _on_agent_telemetry(")
end = s.find("    def _on_kernel_denial(")
if start < 0 or end < 0 or s.count("    def _on_agent_telemetry(") != 1 or end < start:
    sys.exit("ABORT [telemetry]: could not locate _on_agent_telemetry boundaries; nothing written.")
new_fn = '''    def _poll_network(self) -> None:
        """Bytes sent/received per agent container since the previous cycle."""
        deltas = self.netctr.poll()
        with self._telemetry_lock:
            for agent_id, (tx, rx) in deltas.items():
                self.extractor.record_network(agent_id, tx, rx)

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

'''
s = s[:start] + new_fn + s[end:]

# 4. status file: baseline length + which frozen models exist
s = once(s, """            "baseline_windows": {
                a: len(self.extractor._baseline_msg_freq.get(a, []))
                for a in self.extractor.get_active_agents()
            },
""", """            "baseline_windows": {
                a: self.extractor.get_baseline_size(a)
                for a in self.extractor.get_active_agents()
            },
            "models": {
                a: self.extractor.model_status(a)
                for a in self.extractor.get_active_agents()
            },
""", "status")

compile(s, path, "exec")
open(path, "w", newline="").write(s.replace("\n", "\r\n") if crlf else s)
print("OK: 4 edits applied to", path)
