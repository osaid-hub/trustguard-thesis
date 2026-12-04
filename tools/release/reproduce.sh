#!/bin/bash
# Reproduce the two pre-registered results files from the shipped evidence, without touching evidence/.
# Needs: the release assets trustguard_logs.tar.zst and trustguard_models.tar.gz extracted in the repo root,
#        a Python 3.11 venv with requirements.txt at ./venv (or set PY=...).
# Usage (repo root):  bash tools/release/reproduce.sh
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$ROOT"
PY="${PY:-$ROOT/venv/bin/python3}"
for f in logs/features.jsonl logs/scores.jsonl logs/baseline_tiers.jsonl layer2_trust/models/baseline_ifs.pkl layer2_trust/models/lstm_weights.pt; do
  [ -s "$f" ] || { echo "missing $f - extract the release assets first (see README)"; exit 1; }; done
WORK="$(mktemp -d /tmp/tg_reproduce.XXXXXX)"; mkdir -p "$WORK/home/tg_evidence"
cp evidence/* "$WORK/home/tg_evidence/"                                    # scratch copy; outputs land here
rm -f "$WORK/home/tg_evidence/round2_final_results.json" "$WORK/home/tg_evidence/repl_results.json" "$WORK/home/tg_evidence/hypothesis_verdicts.json"
export HOME="$WORK/home" PATH="$ROOT/tools/release/bin:$PATH" PYTHONPATH="$ROOT" PYTHONDONTWRITEBYTECODE=1
echo "== round2_final_analysis.py (497-trial run; ~6 min)"; "$PY" tools/round2_final_analysis.py > "$WORK/round2_stdout.txt"
echo "== repl_analysis.py (replication; ~2 min)";         "$PY" tools/repl_analysis.py  > "$WORK/repl_stdout.txt"
echo "== hypothesis_table.py";                              "$PY" tools/hypothesis_table.py | tail -7
"$PY" - "$ROOT/evidence" "$HOME/tg_evidence" <<'PY'
import json, sys
def diff(a, b, p, out):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            if k not in a or k not in b: out.append(p + "." + str(k))
            else: diff(a[k], b[k], p + "." + str(k), out)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)): diff(x, y, f"{p}[{i}]", out)
    elif a != b: out.append(p)
for f in ("round2_final_results.json", "repl_results.json", "hypothesis_verdicts.json"):
    A, B = json.load(open(f"{sys.argv[1]}/{f}")), json.load(open(f"{sys.argv[2]}/{f}"))
    if f == "hypothesis_verdicts.json":
        A, B = A["rows"], B["rows"]
    out = []; diff(A, B, "", out)
    print(f"{f}: {'IDENTICAL' if not out else str(len(out)) + ' differing paths: ' + ', '.join(out[:5])}")
PY
echo "outputs in $WORK (evidence/ untouched). Expected: trials.lockups_s may differ (see README, 'Provenance')."
