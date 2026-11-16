"""P-H3 overhead sampler (task 6b). Unprivileged and read-only, except that it appends to its own output file.

Subcommands (run from the repo root with venv/bin/python3):
  header --out F --plan JSON     create F (refuses if it exists) with one header record:
                                 kernel, uptime, CPUs, CLK_TCK, health/preflight gate results, cgroups, plan
  sample --out F --block A1 --duration S [--interval 10]
                                 append one record every interval for S seconds
  event  --out F --msg TEXT      append an event record (main.py stop/start, unpin, dashboard stop/start, ...)
  test                           30 s dry run: header + samples to /tmp/overhead_test_<ts>.jsonl (stops nothing)

Each sample holds RAW cumulative counters; tools/overhead_analysis.py turns consecutive samples into rates:
  /proc/stat "cpu" line (jiffies)  -> whole-VM CPU
  cgroup v2 cpu.stat usage_usec    -> per-container CPU (4 agents + orchestrator)
  /proc/<main.py>/stat + status    -> main.py utime+stime (ticks) and VmRSS
  /proc/loadavg                    -> load average
"""
import argparse, hashlib, json, os, platform, subprocess, sys, time

CONTAINERS = ["trustguard_orchestrator", "trustguard_agent1", "trustguard_agent2", "trustguard_agent3", "trustguard_agent4"]
MAIN_CMD = ["venv/bin/python3", "main.py"]          # same identity the gates use (pgrep ^venv/bin/python3 main.py)
DASH_MARK = "dashboard_v2/server.py"
CPU_FIELDS = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal", "guest", "guest_nice"]


def procs():
    """Yield (pid, argv) for every readable process."""
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                argv = open(f"/proc/{d}/cmdline", "rb").read().split(b"\0")[:-1]
                yield int(d), [a.decode(errors="replace") for a in argv]
            except OSError:
                pass


def main_pids():
    return [p for p, a in procs() if a[:2] == MAIN_CMD]


def dashboard_running():
    return any(any(DASH_MARK in x for x in a) for _, a in procs())


def cgroup_paths():
    out = {}
    for c in CONTAINERS:
        try:
            cid = subprocess.run(["docker", "inspect", "-f", "{{.Id}}", c], capture_output=True, text=True, timeout=20).stdout.strip()
        except Exception:
            cid = ""
        out[c] = f"/sys/fs/cgroup/system.slice/docker-{cid}.scope/cpu.stat" if cid else None
    return out


def read_cpu():
    with open("/proc/stat") as f:
        parts = f.readline().split()
    assert parts[0] == "cpu"
    return dict(zip(CPU_FIELDS, map(int, parts[1:1 + len(CPU_FIELDS)])))


def read_usage(path):
    try:
        for line in open(path):
            k, v = line.split()
            if k == "usage_usec":
                return int(v)
    except (OSError, TypeError):
        return None


def read_main():
    pids = main_pids()
    if len(pids) != 1:
        return {"n_procs": len(pids)}
    p = pids[0]
    try:
        st = open(f"/proc/{p}/stat").read()
        f = st[st.rindex(")") + 2:].split()            # fields after "(comm)"; f[0] = state (field 3)
        rss = next((int(l.split()[1]) for l in open(f"/proc/{p}/status") if l.startswith("VmRSS:")), None)
        return {"n_procs": 1, "pid": p, "utime": int(f[11]), "stime": int(f[12]), "starttime": int(f[19]),
                "threads": int(f[17]), "rss_kb": rss}
    except OSError:
        return {"n_procs": 0}


def gate(script):
    r = subprocess.run(["venv/bin/python3", script], capture_output=True, text=True, timeout=120)
    return {"rc": r.returncode, "out": (r.stdout + r.stderr).strip()[-500:]}


def append(path, rec):
    with open(path, "a") as f:
        f.write(json.dumps(rec) + "\n")


def require_ours(path):
    """Only ever append to a file this sampler created (first record = our header)."""
    try:
        first = json.loads(open(path).readline())
    except Exception:
        sys.exit(f"STOP: {path} is missing or not a sampler file")
    if first.get("type") != "header" or first.get("tool") != "tools/overhead_sampler.py":
        sys.exit(f"STOP: {path} was not created by this sampler - refusing to append")


def header(out, plan, test=False):
    rec = {"type": "header", "tool": "tools/overhead_sampler.py", "test_mode": test,
           "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
           "created_ts": time.time(), "created_local": time.strftime("%Y-%m-%d %H:%M:%S %z"),
           "kernel": platform.release(), "uptime_s": float(open("/proc/uptime").read().split()[0]),
           "ncpu": os.cpu_count(), "clk_tck": os.sysconf("SC_CLK_TCK"),
           "health_gate": gate("tools/health_gate.py"), "preflight_gate": gate("tools/preflight_gate.py"),
           "main_py_at_start": read_main(), "dashboard_running_at_start": dashboard_running(),
           "cgroups": cgroup_paths(), "plan": plan}
    with open(out, "x") as f:                            # "x": never overwrite
        f.write(json.dumps(rec) + "\n")
    print(f"header -> {out} | kernel {rec['kernel']} | health gate rc={rec['health_gate']['rc']} "
          f"| preflight rc={rec['preflight_gate']['rc']} | main.py {rec['main_py_at_start']}")
    return rec


def sample(out, block, duration, interval, test=False):
    require_ours(out)
    cg = json.loads(open(out).readline())["cgroups"]
    cond = "TEST" if test else block[0]
    t_end = time.monotonic() + duration
    n = 0
    while True:
        rec = {"type": "sample", "block": block, "cond": cond, "ts": time.time(), "mono": time.monotonic(),
               "cpu": read_cpu(), "containers": {c: read_usage(p) for c, p in cg.items()},
               "main": read_main(), "loadavg": open("/proc/loadavg").read().split()[:4],
               "dashboard_running": dashboard_running()}
        append(out, rec); n += 1
        if rec["mono"] >= t_end:
            break
        time.sleep(max(0.0, min(interval - (time.monotonic() - rec["mono"]), t_end - time.monotonic())))
    print(f"block {block}: {n} samples -> {out}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("header"); h.add_argument("--out", required=True); h.add_argument("--plan", default="{}")
    s = sub.add_parser("sample"); s.add_argument("--out", required=True); s.add_argument("--block", required=True)
    s.add_argument("--duration", type=float, required=True); s.add_argument("--interval", type=float, default=10.0)
    e = sub.add_parser("event"); e.add_argument("--out", required=True); e.add_argument("--msg", required=True)
    sub.add_parser("test")
    a = ap.parse_args()
    if not os.path.exists("main.py") or not os.path.exists("venv/bin/python3"):
        sys.exit("STOP: run from the repo root with venv/bin/python3")
    if a.cmd == "header":
        header(a.out, json.loads(a.plan))
    elif a.cmd == "sample":
        if not a.block[:1] in ("A", "B"):
            sys.exit("STOP: block must start with A or B")
        sample(a.out, a.block, a.duration, a.interval)
    elif a.cmd == "event":
        require_ours(a.out)
        append(a.out, {"type": "event", "ts": time.time(), "local": time.strftime("%H:%M:%S"), "msg": a.msg,
                       "main": read_main(), "dashboard_running": dashboard_running()})
        print(f"event: {a.msg}")
    elif a.cmd == "test":
        out = f"/tmp/overhead_test_{time.strftime('%Y%m%d_%H%M%S')}.jsonl"
        header(out, {"test": "30 s dry run, nothing stopped or started"}, test=True)
        sample(out, "T1", 30, 10, test=True)
        append(out, {"type": "event", "ts": time.time(), "msg": "test complete", "main": read_main(),
                     "dashboard_running": dashboard_running()})
        print("TEST FILE:", out)


if __name__ == "__main__":
    main()
