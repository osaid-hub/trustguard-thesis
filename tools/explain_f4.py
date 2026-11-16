#!/usr/bin/env python3
"""Why does f4 (syscall deviation) fire on healthy agents? Shows the raw syscall
counts and monitor poll bytes of the high windows next to the typical window."""
import json, sys, numpy as np
NAMES = {0:"read",1:"write",3:"close",7:"poll",9:"mmap",16:"ioctl",35:"nanosleep",39:"getpid",
         44:"sendto",45:"recvfrom",47:"recvmsg",202:"futex",228:"clock_gettime",232:"epoll_wait",
         233:"epoll_ctl",257:"openat",262:"newfstatat",291:"epoll_create1",318:"getrandom",
         41:"socket",42:"connect",43:"accept",288:"accept4",46:"sendmsg",54:"setsockopt"}
nm = lambda i: NAMES.get(int(i), str(i))
rows = []
for l in open("logs/features.jsonl"):
    try:
        r = json.loads(l)
        if r.get("raw") and r.get("probe"): rows.append(r)
    except Exception: pass
print("windows with probe data:", len(rows))
if not rows: sys.exit("no probe data in logs/features.jsonl")
for agent in sorted({r["agent_id"] for r in rows}):
    R = [r for r in rows if r["agent_id"] == agent][30:]
    if len(R) < 5: continue
    f4 = np.array([r["features"][3] for r in R])
    mon = np.array([r["probe"]["monitor_tx"] for r in R], float)
    nsys = np.array([r["probe"]["n_syscalls"] for r in R], float)
    ntask = np.array([r["raw"]["n_tasks"] for r in R], float)
    def corr(a, b): return float(np.corrcoef(a, b)[0, 1]) if a.std() > 0 and b.std() > 0 else float("nan")
    print(f"\n{agent}: {len(R)} scored windows | median syscalls={np.median(nsys):.0f} "
          f"median monitor_tx={np.median(mon):.0f} B")
    print(f"   corr(f4, monitor_tx)={corr(f4, mon):.2f}  corr(f4, n_syscalls)={corr(f4, nsys):.2f} "
          f"corr(f4, n_tasks)={corr(f4, ntask):.2f}")
    ids = sorted({int(k) for r in R for k in r["raw"]["sys_counts"]})
    med = {i: np.median([r["raw"]["sys_counts"].get(str(i), 0) for r in R]) for i in ids}
    for idx in np.argsort(-f4)[:3]:
        r = R[idx]
        if f4[idx] < 0.3: break
        dev = sorted(((abs(r["raw"]["sys_counts"].get(str(i), 0) - med[i]), i) for i in ids), reverse=True)[:4]
        print(f"   cycle {r['cycle']} f4={f4[idx]:.2f} syscalls={nsys[idx]:.0f} monitor_tx={mon[idx]:.0f} "
              f"tasks={ntask[idx]:.0f} | biggest deviations vs median: " +
              ", ".join(f"{nm(i)} {r['raw']['sys_counts'].get(str(i),0)} (typ {med[i]:.0f})" for _, i in dev))
