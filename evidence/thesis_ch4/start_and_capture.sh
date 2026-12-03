#!/bin/bash
# Start TrustGuard (main.py) and capture evidence items 01 (bpftool) and 03 (docker ps).
# Run in a real terminal:  bash ~/trustguard/evidence/start_and_capture.sh
# Does NOT run any trial. Refuses to overwrite existing 01/03 files.
cd ~/trustguard || exit 1
for f in evidence/01_bpftool_progs.txt evidence/03_docker_ps.txt; do
  [ -e "$f" ] && { echo "STOP: $f exists - not overwriting"; exit 1; }
done
sudo -v || exit 1

if pgrep -f '^venv/bin/python3 main.py' >/dev/null || pgrep -f '^sudo venv/bin/python3 main.py' >/dev/null; then
  echo "main.py already running - not starting a second one"
else
  setsid nohup sudo venv/bin/python3 main.py > logs/main_evidence.log 2>&1 < /dev/null &
  echo "started main.py (log: logs/main_evidence.log)"
fi

# wait (max 180 s) until the LSM enforce programs are loaded and attached
for i in $(seq 1 36); do
  sudo bpftool prog list 2>/dev/null | grep -q -E "lsm" && break
  sleep 5
done
sleep 10   # let the observe probes attach as well

C1='sudo bpftool prog list | grep -i -E "trustguard|lsm|sys_enter|tcp_"'
{ echo "\$ $C1"; echo "# captured $(date -Is); main.py: $(pgrep -af '^venv/bin/python3 main.py' | head -1)"; echo "------------------------------------------------------------------------------";
  sudo bpftool prog list | grep -i -E "trustguard|lsm|sys_enter|tcp_"; } > evidence/01_bpftool_progs.txt

C3='docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"'
{ echo "\$ $C3"; echo "# captured $(date -Is)"; echo "------------------------------------------------------------------------------";
  docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"; } > evidence/03_docker_ps.txt

echo; echo "===== evidence/01_bpftool_progs.txt ====="; cat evidence/01_bpftool_progs.txt
echo; echo "===== evidence/03_docker_ps.txt ====="; cat evidence/03_docker_ps.txt
echo; echo "Done. No trial was run. main.py keeps running (stop it later with: sudo pkill -f '^venv/bin/python3 main.py')."
