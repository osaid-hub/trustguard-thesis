#!/usr/bin/env python3
"""Phase 3.C.0: collection mode (system.enforce_kernel) + per-message raw logging."""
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
 ('            "text": " ".join(t.outputs).lower(),\n',
  '            "msgs": [o.lower() for o in t.outputs],\n', "msgs")])
patch(main, [
 ('        self.audit = AuditLogger(config["system"]["log_path"])\n',
  '        self.audit = AuditLogger(config["system"]["log_path"])\n\n'
  '        # false = score and log only; tiers are never pushed into the kernel\n'
  '        # (used for baseline / data collection). No default: key is required.\n'
  '        self.enforce_kernel = bool(config["system"]["enforce_kernel"])\n'
  '        logger.info(f"Kernel enforcement: {\'ON\' if self.enforce_kernel else \'OFF (collection mode)\'}")\n',
  "flag"),
 ("        if ns_id:\n            self.enforcer.set_agent_tier(ns_id, tier_int)\n",
  "        if ns_id and self.enforce_kernel:\n            self.enforcer.set_agent_tier(ns_id, tier_int)\n", "push"),
 ('            "in_grace":      in_grace,\n',
  '            "in_grace":      in_grace,\n            "enforce_kernel": self.enforce_kernel,\n', "status")])
print("OK: collection mode + msgs logging")
