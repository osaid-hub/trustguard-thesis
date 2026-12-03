#!/usr/bin/python3
"""LEGACY/PROTOTYPE: not used in the reported results.
Feasibility probe: BCC tracepoint + LSM attach on this kernel.
Observation only: counts events per network namespace, blocks nothing."""
import subprocess, time, os
from bcc import BPF

prog = r"""
#include <linux/sched.h>
#include <linux/nsproxy.h>
#include <linux/ns_common.h>
#include <net/net_namespace.h>

BPF_HASH(sys_counts, u64, u64);
BPF_HASH(open_counts, u64, u64);

static __always_inline u64 net_ns_id(void) {
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    return t->nsproxy->net_ns->ns.inum;
}

TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    u64 ns = net_ns_id();
    sys_counts.increment(ns);
    return 0;
}

LSM_PROBE(file_open, struct file *file) {
    u64 ns = net_ns_id();
    open_counts.increment(ns);
    return 0;   /* allow everything: probe only */
}
"""

def container_ns():
    out = {}
    for name in ["trustguard_agent1","trustguard_agent2","trustguard_agent3",
                 "trustguard_agent4","trustguard_orchestrator"]:
        pid = subprocess.run(["docker","inspect","-f","{{.State.Pid}}",name],
                             capture_output=True, text=True).stdout.strip()
        if pid and pid != "0":
            link = os.readlink(f"/proc/{pid}/ns/net")   # e.g. net:[4026532489]
            out[int(link.split("[")[1].rstrip("]"))] = name
    return out

print("Compiling and loading...")
b = BPF(text=prog)
print("Loaded OK: tracepoint + LSM program attached")
print("Collecting for 10 seconds...")
time.sleep(10)

ns_map = container_ns()
sc = {k.value: v.value for k, v in b["sys_counts"].items()}
oc = {k.value: v.value for k, v in b["open_counts"].items()}
print(f"\nNamespaces seen: {len(sc)}")
print(f"{'container':26s} {'net_ns_id':>12s} {'syscalls':>10s} {'file_opens':>11s}")
for ns, name in ns_map.items():
    print(f"{name:26s} {ns:>12d} {sc.get(ns,0):>10d} {oc.get(ns,0):>11d}")
host = max(sc, key=sc.get) if sc else None
print(f"\nBusiest namespace (likely host): {host} -> {sc.get(host,0)} syscalls")
