#!/usr/bin/env python3
"""Standalone check of the observation probe (run with sudo, main.py STOPPED).
Window A: three /telemetry requests are made to agent_1 only.
Window B: nobody polls. Compare the bytes attributed to the gateway address."""
import sys, time, urllib.request
sys.path.insert(0, ".")
from evaluation.config_loader import load, discover_endpoints
from layer3_ebpf.observe_probe import (ObserveProbe, discover_monitor_ips,
                                        container_netns_inode)

NAMES = {0: "read", 1: "write", 2: "open", 3: "close", 4: "stat", 5: "fstat", 6: "lstat",
         7: "poll", 8: "lseek", 9: "mmap", 10: "mprotect", 11: "munmap", 12: "brk",
         13: "rt_sigaction", 14: "rt_sigprocmask", 16: "ioctl", 17: "pread64",
         20: "writev", 21: "access", 23: "select", 24: "sched_yield", 28: "madvise",
         35: "nanosleep", 39: "getpid", 41: "socket", 42: "connect", 43: "accept",
         44: "sendto", 45: "recvfrom", 46: "sendmsg", 47: "recvmsg", 48: "shutdown",
         49: "bind", 50: "listen", 51: "getsockname", 52: "getpeername", 54: "setsockopt",
         55: "getsockopt", 72: "fcntl", 79: "getcwd", 89: "readlink", 202: "futex",
         217: "getdents64", 228: "clock_gettime", 230: "clock_nanosleep", 232: "epoll_wait",
         233: "epoll_ctl", 257: "openat", 262: "newfstatat", 270: "pselect6", 281: "epoll_pwait",
         288: "accept4", 291: "epoll_create1", 318: "getrandom"}

cfg = load()
eps = discover_endpoints(cfg)
agents = cfg.agents
ns = {a: container_netns_inode(c) for a, c in agents.items()}
mon = discover_monitor_ips(list(agents.values()) + [cfg.get("containers.orchestrator", str)])
print("namespaces:", ns); print("monitor (gateway) addresses:", mon)

probe = ObserveProbe()
if not probe.load():
    sys.exit("probe failed to load - see the error above")
try:
    probe.watch(ns.values())
    probe.poll()                       # prime
    def show(title, res):
        print(f"\n===== {title}")
        for a in agents:
            r = res.get(ns[a])
            if r is None:
                print(f"{a}: (no data)"); continue
            tot = sum(r["syscalls"].values())
            top = sorted(r["syscalls"].items(), key=lambda x: -x[1])[:6]
            print(f"{a}: {tot} syscalls; top: " +
                  ", ".join(f"{NAMES.get(i, i)}={n}" for i, n in top))
            for (ip, d), b in sorted(r["net"].items()):
                tag = "MONITOR" if ip in mon else "other"
                print(f"     net {'sent' if d == 0 else 'recv'} {b:>8} B  peer {ip:<14} [{tag}]")
            f = sorted(r["files"].items(), key=lambda x: -x[1])[:6]
            print("     files:", ", ".join(f"{p}={n}" for p, n in f) or "-")
    t0 = time.time()
    for _ in range(3):
        urllib.request.urlopen(eps["agent_1"] + "/telemetry", timeout=5).read()
        time.sleep(1)
    time.sleep(max(0, 10 - (time.time() - t0)))
    show("WINDOW A: 3 monitor polls to agent_1 only", probe.poll())
    time.sleep(10)
    show("WINDOW B: nobody polls", probe.poll())
finally:
    probe.unload()
