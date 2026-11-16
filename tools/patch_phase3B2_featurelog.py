#!/usr/bin/env python3
"""Phase 3.B2: write every feature vector to logs/features.jsonl (next to the status file)."""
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

s = once(s, "            msgs_this_window = self._pending_msgs.pop(agent_id, 0)\n",
"""            msgs_this_window = self._pending_msgs.pop(agent_id, 0)
        self._log_features(agent_id, features, in_grace)
""", "call")

s = once(s, "    def _poll_network(self) -> None:\n",
'''    def _log_features(self, agent_id: str, features, in_grace: bool) -> None:
        """Append one feature vector per agent per window (raw material for the
        baseline and for diagnosing the detector). Never raises."""
        try:
            rec = {"ts": time.time(), "cycle": self._total_cycles, "agent_id": agent_id,
                   "in_grace": bool(in_grace), "reset_id": self._last_reset_id,
                   "features": [round(float(x), 5) for x in features]}
            with open(STATUS_PATH.parent / "features.jsonl", "a") as f:
                f.write(json.dumps(rec) + "\\n")
        except Exception as e:
            logger.debug(f"feature log failed: {e}")

    def _poll_network(self) -> None:
''', "method")
compile(s, path, "exec")
open(path, "w", newline="").write(s.replace("\n", "\r\n") if crlf else s)
print("OK: 2 edits applied to", path)
