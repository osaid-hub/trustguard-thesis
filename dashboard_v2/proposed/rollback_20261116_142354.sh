#!/bin/bash
# Roll back the dashboard swap of 20261116_142354 (restores page + server.py; data files were never overwritten)
cd ~/trustguard
cp ~/tg_evidence/index_before_repl_20261116_142354.html dashboard_v2/index.html
cp ~/tg_evidence/server_py_before_repl_20261116_142354.py dashboard_v2/server.py
cmp ~/tg_evidence/trials_cache_before_repl_20261116_142354.json dashboard_v2/trials_cache.json || cp ~/tg_evidence/trials_cache_before_repl_20261116_142354.json dashboard_v2/trials_cache.json
pkill -f "dashboard_v2/server.py" ; sleep 1
setsid nohup venv/bin/python3 dashboard_v2/server.py > logs/dashboard_server.log 2>&1 < /dev/null &
sleep 3; curl -s -o /dev/null -w "dashboard :8010 -> HTTP %{http_code}\n" http://127.0.0.1:8010/
