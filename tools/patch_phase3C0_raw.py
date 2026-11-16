#!/usr/bin/env python3
"""Phase 3.B3: keep each window's raw material (for diagnosis and for Phase 5)."""
import sys
def once(text, old, new, label):
    n = text.count(old)
    if n != 1:
        sys.exit(f"ABORT [{label}]: anchor matched {n} times (need 1); nothing written.\n{old}")
    return text.replace(old, new)

def patch(path, edits):
    src = open(path, newline="").read()
    crlf = "\r\n" in src
    s = src.replace("\r\n", "\n")
    for old, new, label in edits:
        s = once(s, old, new, label)
    compile(s, path, "exec")
    open(path, "w", newline="").write(s.replace("\n", "\r\n") if crlf else s)

fe, main = sys.argv[1], sys.argv[2]
patch(fe, [
 ("        self._task_cursor: Dict[str, float] = {}\n",
  "        self._task_cursor: Dict[str, float] = {}\n\n"
  "        # Raw material of the most recent window, per agent (diagnosis / Phase 5)\n"
  "        self.last_raw: Dict[str, dict] = {}\n", "init"),
 ("        t.reset()\n        return features\n",
  """        self.last_raw[agent_id] = {
            "n_msgs": self._msg_count(t), "n_out": len(t.outputs),
            "n_chars": sum(len(o) for o in t.outputs),
            "text": " ".join(t.outputs).lower(),
            "n_tasks": t.tasks_attempted, "n_ok": t.tasks_completed,
            "resp": [round(x, 3) for x in t.response_times],
            "net_seen": t.net_seen, "bytes_sent": t.bytes_sent,
            "bytes_recv": t.bytes_received,
            "sys_counts": {str(k): v for k, v in t.syscall_counts.items()},
            "files": list(t.files_accessed),
        }
        t.reset()
        return features
""", "raw")])
patch(main, [
 ('                   "features": [round(float(x), 5) for x in features]}\n',
  '                   "features": [round(float(x), 5) for x in features],\n'
  '                   "raw": self.extractor.last_raw.get(agent_id)}\n', "log")])
print("OK: raw-material logging added")
