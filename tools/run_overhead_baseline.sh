#!/bin/bash
# P-H3 overhead baseline (task 6b): A-B-A-B, 30 min per block.
#   A = agents only: main.py stopped and its eBPF pins removed (no TrustGuard code in the kernel)
#   B = agents + main.py exactly as in the trials; sampling starts only after main.py uptime >= 1900 s
# Output: NEW ~/tg_evidence/overhead_baseline_<TS>.jsonl (+ main.py log of the B blocks: main_overhead_<TS>.log)
#
# Usage (normal terminal, repo root not required):
#   sudo -v
#   bash ~/trustguard/tools/run_overhead_baseline.sh --unpin --check   # preconditions + plan only, changes nothing
#   bash ~/trustguard/tools/run_overhead_baseline.sh --unpin           # the real run (~3 h 10 min)
#   (--unpin = A without any TrustGuard eBPF; --keep-pins = A with the enforce LSM still attached. One is required.)
#
# Refuses to start if: a trial loop holds /tmp/tg_trials.lock or a runner is alive, sudo is not cached,
# preflight_gate or health_gate fails, or the output file exists.
# On exit / Ctrl+C: main.py is left running (its normal state), the dashboard is restarted, the lock released.
set -u
R=/home/trustguard/trustguard; E=/home/trustguard/tg_evidence; cd "$R" || exit 1
PY=venv/bin/python3; SAMPLER="$PY tools/overhead_sampler.py"
BLOCK_S=1800; WARM_S=1900; SETTLE_S=120; INTERVAL=10; STOP_WAIT_S=90
TS=$(date +%Y%m%d_%H%M%S); OUT=$E/overhead_baseline_$TS.jsonl; MAINLOG=$E/main_overhead_$TS.log
DASHLOG=$R/logs/dashboard_server.log
CHECK=0; PINS=""
for a in "$@"; do case "$a" in
  --check) CHECK=1 ;;
  --unpin) PINS=unpin ;;          # A = no TrustGuard eBPF at all (sudo rm of the leftover /sys/fs/bpf/tg_* pins)
  --keep-pins) PINS=keep ;;       # A = main.py stopped, but the enforce LSM stays attached (empty map, allows all)
  *) echo "unknown option $a"; exit 2 ;;
esac; done
[ -n "$PINS" ] || { echo "REFUSED: choose --unpin (true unprotected baseline, needs sudo rm on /sys/fs/bpf/tg_*) or --keep-pins"; exit 2; }

say() { echo "[$(date +%H:%M:%S)] $*"; }
die() { say "REFUSED: $*"; exit 2; }
main_pid() { pgrep -f '^venv/bin/python3 main.py' | head -1; }
ev() { [ -f "$OUT" ] && $SAMPLER event --out "$OUT" --msg "$*" >/dev/null; say "$*"; }

# ---------------------------------------------------------------- preconditions (read-only)
[ -x "$PY" ] || die "venv/bin/python3 missing"
exec 9>/tmp/tg_trials.lock
flock -n 9 || die "a trial loop holds /tmp/tg_trials.lock"
pgrep -f 'run_replication.sh|run_round2_final.sh|run_round2_verify.sh|trial_runner.py|run_one_trial.py' >/dev/null && die "a trial runner process is alive"
sudo -n true 2>/dev/null || die "sudo credentials not cached - run 'sudo -v' in this terminal first"
[ "$(pgrep -fc '^venv/bin/python3 main.py')" = "1" ] || die "need exactly one main.py running (its normal state) before the run"
$PY tools/preflight_gate.py || die "preflight gate failed (containers >= 90 min, main.py >= 300 s, fresh status)"
$PY tools/health_gate.py   || die "health gate failed (median f4 > 0.10 or too few windows) - reboot the host"
[ -e "$OUT" ] && die "$OUT exists"
ETA=$(( 2*(STOP_WAIT_S/3 + SETTLE_S + BLOCK_S) + 2*(WARM_S + BLOCK_S) + 120 ))
say "preconditions OK | plan A1-B1-A2-B2, ${BLOCK_S}s blocks, ${INTERVAL}s sampling, warm-up ${WARM_S}s, settle ${SETTLE_S}s"
say "expected duration ~$((ETA/60)) min -> finish around $(date -d "+${ETA} sec" +%H:%M)"
say "output: $OUT"
if [ $CHECK = 1 ]; then say "--check only: nothing changed"; exit 0; fi

# ---------------------------------------------------------------- helpers that change state
start_dash() {
  pgrep -f 'dashboard_v2/server.py' >/dev/null && return 0
  setsid nohup $PY dashboard_v2/server.py >> "$DASHLOG" 2>&1 < /dev/null 9>&- &
  sleep 3; ev "dashboard restarted (pid $(pgrep -f 'dashboard_v2/server.py' | head -1))"
}
stop_dash() {
  pkill -f 'dashboard_v2/server.py' && sleep 2
  ev "dashboard stopped (running now: $(pgrep -fc 'dashboard_v2/server.py'))"
}
start_main() {
  [ -n "$(main_pid)" ] && return 0
  sudo -n setsid nohup venv/bin/python3 main.py >> "$MAINLOG" 2>&1 < /dev/null 9>&- &
  for _ in $(seq 60); do sleep 1; [ -n "$(main_pid)" ] && break; done
  [ -n "$(main_pid)" ] || { ev "ERROR: main.py did not start"; return 1; }
  ev "main.py started (pid $(main_pid), log $MAINLOG)"
}
stop_main() {
  local P; P=$(main_pid); [ -z "$P" ] && return 0
  sudo -n kill -TERM "$P"                       # main.py _shutdown(): unloads the observe probe, stops cleanly
  for _ in $(seq $STOP_WAIT_S); do sleep 1; [ -z "$(main_pid)" ] && break; done
  [ -z "$(main_pid)" ] || { ev "ERROR: main.py (pid $P) did not stop within ${STOP_WAIT_S}s"; return 1; }
  ev "main.py stopped (pid $P)"
}
unpin() {
  # main.py's shutdown leaves the enforce LSM pinned (it never calls enforcer.unload()); for a true
  # unprotected baseline remove the pins exactly as the loaders' own unload() does (system fails open).
  if [ "$PINS" = keep ]; then ev "pins kept (--keep-pins): enforce LSM stays attached during A"; return 0; fi
  sudo -n rm -rf /sys/fs/bpf/tg_enforce /sys/fs/bpf/tg_enforce_maps /sys/fs/bpf/tg_observe /sys/fs/bpf/tg_observe_maps
  ev "eBPF pins after unpin: [$(sudo -n ls /sys/fs/bpf 2>&1 | tr '\n' ' ')]"
}

STATUS=aborted
cleanup() {
  trap - EXIT INT TERM
  [ -n "${KA:-}" ] && kill "$KA" 2>/dev/null
  if [ -z "$(main_pid)" ]; then start_main || say "!! main.py could not be restarted - start it manually"; fi
  start_dash
  ev "run $STATUS - system restored: main.py pid $(main_pid), dashboard $(pgrep -fc 'dashboard_v2/server.py')"
  say "data: $OUT"
  say "analyse: venv/bin/python3 tools/overhead_analysis.py --in $OUT"
}
trap cleanup EXIT
trap 'say "interrupted"; exit 130' INT TERM

# keep the sudo timestamp alive for the whole run (default timeout 15 min)
( while sleep 60; do sudo -n -v 2>/dev/null || break; done ) 9>&- &
KA=$!

PLAN=$(printf '{"order":["A1","B1","A2","B2"],"block_s":%d,"interval_s":%d,"warmup_s":%d,"settle_s":%d,"main_log":"%s","pins_in_A":"%s"}' \
       $BLOCK_S $INTERVAL $WARM_S $SETTLE_S "$MAINLOG" "$PINS")
$SAMPLER header --out "$OUT" --plan "$PLAN" || exit 1
stop_dash

for BLK in A1 B1 A2 B2; do
  if [ "${BLK:0:1}" = A ]; then
    stop_main || exit 1
    unpin
    say "$BLK: settle ${SETTLE_S}s (not sampled)"; sleep $SETTLE_S
  else
    start_main || exit 1
    say "$BLK: warm-up until main.py uptime >= ${WARM_S}s (not sampled)"
    while :; do
      P=$(main_pid); [ -z "$P" ] && { ev "ERROR: main.py died during warm-up"; exit 1; }
      [ "$(ps -o etimes= -p "$P" | tr -d ' ')" -ge $WARM_S ] && break; sleep 30
    done
  fi
  ev "$BLK: sampling ${BLOCK_S}s"
  $SAMPLER sample --out "$OUT" --block "$BLK" --duration $BLOCK_S --interval $INTERVAL || exit 1
done
STATUS=complete
