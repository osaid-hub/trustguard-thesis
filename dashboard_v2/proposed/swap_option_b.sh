#!/bin/bash
# Dashboard swap, option B (user-approved 2026-11-16).
# 1. back up the 4 live dashboard files + server.py to ~/tg_evidence/*_before_repl_<TS>
# 2. point server.py at the _v2 files (nothing in ~/tg_evidence is overwritten)
# 3. copy the approved page into place
# 4. write an exact rollback script next to this one
# Run from anywhere:  bash ~/trustguard/dashboard_v2/proposed/swap_option_b.sh
set -eu
R=~/trustguard; E=~/tg_evidence; TS=$(date +%Y%m%d_%H%M%S)
cd "$R"

# refuse to run twice (marker = server already pointing at v2)
if grep -q 'dashboard_results_repl_v2.json' dashboard_v2/server.py; then
  echo "STOP: server.py already points at the v2 files - swap already done"; exit 1; fi
for f in "$E/dashboard_results_repl_v2.json" "$E/dashboard_roc_repl_v2.json" dashboard_v2/trials_cache_v2.json dashboard_v2/proposed/index_proposed.html; do
  [ -s "$f" ] || { echo "STOP: missing $f"; exit 1; }; done

echo "== [1] backups (tag $TS)"
cp -n "$E/dashboard_results.json"     "$E/dashboard_results_before_repl_$TS.json"
cp -n "$E/dashboard_roc.json"         "$E/dashboard_roc_before_repl_$TS.json"
cp -n dashboard_v2/index.html         "$E/index_before_repl_$TS.html"
cp -n dashboard_v2/trials_cache.json  "$E/trials_cache_before_repl_$TS.json"
cp -n dashboard_v2/server.py          "$E/server_py_before_repl_$TS.py"
for p in "$E/dashboard_results.json:$E/dashboard_results_before_repl_$TS.json" "$E/dashboard_roc.json:$E/dashboard_roc_before_repl_$TS.json" \
         "dashboard_v2/index.html:$E/index_before_repl_$TS.html" "dashboard_v2/trials_cache.json:$E/trials_cache_before_repl_$TS.json" \
         "dashboard_v2/server.py:$E/server_py_before_repl_$TS.py"; do
  cmp "${p%%:*}" "${p##*:}" && echo "   backed up ${p%%:*}"; done

echo "== [2] server.py -> v2 data files"
venv/bin/python3 - <<'PY'
p = "dashboard_v2/server.py"; s = open(p).read()
reps = [('_json(HERE / "trials_cache.json", {"trials": [], "n": 0})', '_json(HERE / "trials_cache_v2.json", {"trials": [], "n": 0})'),
        ('_json(E / "dashboard_results.json", {})', '_json(E / "dashboard_results_repl_v2.json", {})'),
        ('_json(E / "dashboard_roc.json", {})', '_json(E / "dashboard_roc_repl_v2.json", {})')]
for a, b in reps:
    assert s.count(a) == 1, a
    s = s.replace(a, b)
open(p, "w").write(s); print("   3 lines changed")
PY

echo "== [3] page"
cp dashboard_v2/proposed/index_proposed.html dashboard_v2/index.html
cmp dashboard_v2/index.html dashboard_v2/proposed/index_proposed.html && echo "   index.html = index_proposed.html"

RB=dashboard_v2/proposed/rollback_$TS.sh
cat > "$RB" <<EOF
#!/bin/bash
# Roll back the dashboard swap of $TS (restores page + server.py; data files were never overwritten)
cd ~/trustguard
cp ~/tg_evidence/index_before_repl_$TS.html dashboard_v2/index.html
cp ~/tg_evidence/server_py_before_repl_$TS.py dashboard_v2/server.py
cmp ~/tg_evidence/trials_cache_before_repl_$TS.json dashboard_v2/trials_cache.json || cp ~/tg_evidence/trials_cache_before_repl_$TS.json dashboard_v2/trials_cache.json
pkill -f "dashboard_v2/server.py" ; sleep 1
setsid nohup venv/bin/python3 dashboard_v2/server.py > logs/dashboard_server.log 2>&1 < /dev/null &
sleep 3; curl -s -o /dev/null -w "dashboard :8010 -> HTTP %{http_code}\n" http://127.0.0.1:8010/
EOF
echo "== [4] rollback script: $RB"
echo "== swap files done (TS=$TS). Restart the server next."
