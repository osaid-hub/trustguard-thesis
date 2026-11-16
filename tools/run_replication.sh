#!/bin/bash
# Round-2 REPLICATION block (prereg_replication.md): 10x scenarios 1-10 + 100 benign, order seed 1112, trial seed 20261112.
# After ANY interruption run this script again: same cutoff, same order, continues after the last saved trial.
cd ~/trustguard
exec 9>/tmp/tg_trials.lock
flock -n 9 || { echo "another trial loop holds the lock - abort"; exit 1; }
E=~/tg_evidence
tail -n +2 $E/repl_sha256.txt | sha256sum -c --quiet || { echo "FROZEN-STATE CHECK FAILED - abort"; exit 1; }
echo "frozen-state check: OK"
if [ ! -f $E/repl_cutoff.txt ]; then
  date +%s > $E/repl_cutoff.txt
  python3 -c "
import random
L = [str(s) for s in range(1, 11) for _ in range(10)] + ['benign'] * 100
random.Random(1112).shuffle(L); print(' '.join(L))" > $E/repl_order.txt
  echo "REPLICATION START $(date -u +%FT%TZ) cutoff=$(cat $E/repl_cutoff.txt)"
fi
CUT=$(cat $E/repl_cutoff.txt)
DONE=$(python3 -c "
import glob
c = int('$CUT'); n = 0
for f in glob.glob('evaluation/runs/pilot_dev/*.json'):
    s = f.rsplit('_', 1)[-1].split('.')[0]
    if s.isdigit() and int(s) >= c: n += 1
print(n)")
read -ra ORDER < $E/repl_order.txt
[ "$DONE" -gt 0 ] && echo "$(date -u +%FT%TZ) resume: $DONE/${#ORDER[@]} saved, continuing at $((DONE+1))" | tee -a $E/repl_interruptions.txt
for ((i=DONE; i<${#ORDER[@]}; i++)); do
  until P=$(pgrep -f "^venv/bin/python3 main.py") && [ "$(ps -o etimes= -p $P | tr -d ' ')" -ge 1900 ]; do sleep 30; done
  until venv/bin/python3 tools/preflight_gate.py; do sleep 60; done
  until venv/bin/python3 tools/health_gate.py; do sleep 120; done
  echo "=== [$((i+1))/${#ORDER[@]}] ${ORDER[$i]} @ $(date -u +%T) ==="
  venv/bin/python3 tools/run_one_trial.py ${ORDER[$i]}
done
date +%s > $E/repl_end.txt
echo "REPLICATION COMPLETE $(date -u +%FT%TZ)"
