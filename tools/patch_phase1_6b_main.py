#!/usr/bin/env python3
"""Phase 1.6b: wire the real Layer 3 loader into main.py."""
import sys
path = sys.argv[1] if len(sys.argv) > 1 else "main.py"
src = open(path).read()
EDITS = []
def edit(old, new): EDITS.append((old, new))

# 1. kernel-denial callback into the loader
edit("""        self.enforcer = TrustGuardLoader(
            event_callback=self._on_syscall_event
        )""",
"""        self.enforcer = TrustGuardLoader(
            event_callback=self._on_syscall_event,
            denial_callback=self._on_kernel_denial
        )""")

# 2. stale namespace cleanup inside refresh_ns_ids
edit("""            self.ns_ids.update(new)
""",
"""            old = {a: self.ns_ids.get(a) for a in changed}
            self.ns_ids.update(new)
            for a in changed:
                if old[a]:
                    self.enforcer.forget_ns(old[a])   # drop stale kernel entry
""")

# 3. denial handler (audit-logged), inserted before refresh_ns_ids
edit("""    def refresh_ns_ids(self) -> list:
""",
"""    def _on_kernel_denial(self, event: dict) -> None:
        \"\"\"Layer 3 reports kernel-level denials (counted by the BPF LSM
        hooks). Each report is written to the hash-chained audit log.\"\"\"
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
""")

# 4. periodic namespace refresh (every 6 cycles = 60 s)
edit("""            self._write_status(in_grace)
""",
"""            if self._total_cycles % 6 == 0:
                self.refresh_ns_ids()

            self._write_status(in_grace)
""")

out = src
for i, (old, new) in enumerate(EDITS, 1):
    n = out.count(old)
    if n != 1:
        sys.exit(f"ABORT: edit {i} anchor matched {n} times (need 1); nothing written.\n{old}")
    out = out.replace(old, new)
compile(out, path, "exec")
open(path, "w").write(out)
print(f"OK: {len(EDITS)} edits applied to {path}")
