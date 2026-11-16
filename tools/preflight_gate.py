"""Pre-flight gate (Phase 7 final): run a trial only in the same steady state as
baseline/pilot. Exit 0 = OK, 1 = wait (reason printed). Protocol, not tuning:
thresholds chosen from the observed post-restart syscall transient (36-68 min)."""
import os, subprocess, sys, time
from datetime import datetime, timezone
MIN_CONTAINER_S, MIN_TG_S, MAX_STATUS_AGE_S, N_CONTAINERS = 5400, 300, 30, 5
def fail(msg): print(f"GATE WAIT {datetime.now():%H:%M:%S}: {msg}", flush=True); sys.exit(1)
try:
    ids = subprocess.check_output(["docker", "ps", "-q", "--filter", "name=trustguard_"]).decode().split()
    if len(ids) != N_CONTAINERS: fail(f"{len(ids)}/{N_CONTAINERS} containers running")
    ages = []
    for line in subprocess.check_output(["docker", "inspect", "--format", "{{.Name}} {{.State.StartedAt}}"] + ids).decode().splitlines():
        name, ts = line.split()
        ts = ts.split(".")[0].rstrip("Z")
        ages.append((time.time() - datetime.fromisoformat(ts).replace(tzinfo=timezone.utc).timestamp(), name))
    a, n = min(ages)
    if a < MIN_CONTAINER_S: fail(f"{n} up {a/60:.0f} min < {MIN_CONTAINER_S/60:.0f} min")
    pid = subprocess.run(["pgrep", "-f", "^venv/bin/python3 main.py"], capture_output=True, text=True).stdout.split()
    if len(pid) != 1: fail(f"TrustGuard processes: {len(pid)} (need exactly 1)")
    up = int(subprocess.check_output(["ps", "-o", "etimes=", "-p", pid[0]]).decode())
    if up < MIN_TG_S: fail(f"TrustGuard up {up}s < {MIN_TG_S}s")
    st = time.time() - os.path.getmtime("logs/tg_status.json")
    if st > MAX_STATUS_AGE_S: fail(f"status file {st:.0f}s old")
except subprocess.CalledProcessError as e:
    fail(f"check failed: {e}")
sys.exit(0)
