#!/usr/bin/env python3
"""Phase 3.C.4: wire the observation probe into main.py.
f4 <- per-syscall counts, f5 <- agent-only TCP bytes (monitor traffic excluded),
f6 <- file-open path prefixes. Anchored; aborts without writing on any mismatch."""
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

# 1. construct: netctr (cross-check only) + observation probe
s = once(s, """        # ── Host-side per-container network byte counters (f5) ──
        from layer2_trust.host_telemetry import ContainerNetCounters
        from layer3_ebpf.ns_registry import DEFAULT_CONTAINERS
        self.netctr = ContainerNetCounters(
            {a: DEFAULT_CONTAINERS[a] for a in ns_ids})
""", """        # ── Host-side per-container byte counters (cross-check only) ──
        from layer2_trust.host_telemetry import ContainerNetCounters
        from layer3_ebpf.ns_registry import DEFAULT_CONTAINERS
        self._agent_containers = {a: DEFAULT_CONTAINERS[a] for a in ns_ids}
        self.netctr = ContainerNetCounters(self._agent_containers)

        # ── Layer 3 observation probe: syscalls (f4), network (f5), files (f6) ──
        from layer3_ebpf.observe_probe import ObserveProbe, discover_monitor_ips
        self.observe = ObserveProbe()
        if not self.observe.load():
            raise RuntimeError("observation probe failed to load - refusing to run "
                               "with features that cannot be measured")
        self.observe.watch(ns_ids.values())
        self._monitor_ips = discover_monitor_ips(self._agent_containers.values())
        self._probe_last: Dict[str, dict] = {}
        logger.info(f"Monitor addresses (excluded from f5): {sorted(self._monitor_ips)}")
""", "construct")

# 2. replace _poll_network body
a = s.find("    def _poll_network(self) -> None:\n")
b = s.find("    def _on_agent_telemetry(")
if s.count("    def _poll_network(self) -> None:\n") != 1 or b < a or a < 0:
    sys.exit("ABORT [poll]: could not locate _poll_network; nothing written.")
s = s[:a] + '''    def _poll_network(self) -> None:
        """Poll the observation probe once per cycle (name kept for the call
        site) and feed f4/f5/f6. TrustGuard's own telemetry polls arrive from
        the Docker gateway address and are excluded from f5."""
        try:
            res = self.observe.poll()
        except Exception as e:
            logger.error(f"observation probe poll failed: {e}")
            return
        host_total = self.netctr.poll()
        with self._telemetry_lock:
            for agent_id, ns in self.ns_ids.items():
                r = res.get(ns)
                if r is None:
                    continue
                tx = rx = mon_tx = mon_rx = 0
                for (ip, direction), nbytes in r["net"].items():
                    if ip in self._monitor_ips:
                        if direction == 0:
                            mon_tx += nbytes
                        else:
                            mon_rx += nbytes
                    elif direction == 0:
                        tx += nbytes
                    else:
                        rx += nbytes
                self.extractor.record_network(agent_id, tx, rx)
                self.extractor.record_syscall_counts(agent_id, r["syscalls"])
                for prefix, n in r["files"].items():
                    for _ in range(n):
                        self.extractor.record_file_access(agent_id, prefix)
                self._probe_last[agent_id] = {
                    "agent_tx": tx, "agent_rx": rx,
                    "monitor_tx": mon_tx, "monitor_rx": mon_rx,
                    "host_total": host_total.get(agent_id),
                    "n_syscalls": sum(r["syscalls"].values()),
                    "files": dict(r["files"]),
                }

''' + s[b:]

# 3. namespace changes: update what the kernel measures
s = once(s, "            self.ns_ids.update(new)\n",
         "            self.ns_ids.update(new)\n"
         "            self.observe.watch(self.ns_ids.values())\n", "refresh")

# 4. clean shutdown
s = once(s, "        self.enforcer.stop_event_listener()\n",
         "        self.enforcer.stop_event_listener()\n        self.observe.unload()\n", "shutdown")

# 5. feature log carries the probe's view of the window
s = once(s, '                   "raw": self.extractor.last_raw.get(agent_id)}\n',
         '                   "raw": self.extractor.last_raw.get(agent_id),\n'
         '                   "probe": self._probe_last.get(agent_id)}\n', "log")

compile(s, path, "exec")
open(path, "w", newline="").write(s.replace("\n", "\r\n") if crlf else s)
print("OK: 5 edits applied - probe wired into f4, f5, f6")
