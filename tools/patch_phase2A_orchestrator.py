#!/usr/bin/env python3
"""Phase 2.A: make the orchestrator's /reset_all honest.

Before: every per-agent failure was swallowed and the endpoint always answered
"all agents reset". After: it returns the result for each agent and answers
HTTP 502 if any agent did not confirm the reset, so the trial runner can mark
the trial invalid instead of measuring on a dirty environment.

Anchored edits; aborts without writing if an anchor is missing.
Usage: python3 tools/patch_phase2A_orchestrator.py layer1_agents/orchestrator.py
"""
import sys
path = sys.argv[1]
raw = open(path, newline="").read()
crlf = "\r\n" in raw
src = raw.replace("\r\n", "\n")   # match on LF, restore endings on write
EDITS = []
def edit(old, new): EDITS.append((old, new))

edit("from fastapi import FastAPI\n",
     "from fastapi import FastAPI\nfrom fastapi.responses import JSONResponse\n")

edit('''    for agent_id, url in AGENT_URLS.items():
        try:
            with httpx.Client(timeout=3.0) as client:
                client.post(f"{url}/reset")
            logger.info(f"Agent {agent_id} reset")
        except Exception as e:
            logger.warning(f"Could not reset {agent_id}: {e}")

    return {"status": "all agents reset"}
''', '''    results = {}
    for agent_id, url in AGENT_URLS.items():
        try:
            with httpx.Client(timeout=3.0) as client:
                r = client.post(f"{url}/reset")
            ok = (r.status_code == 200)
            results[agent_id] = {"ok": ok, "error": None if ok else f"HTTP {r.status_code}"}
            if ok:
                logger.info(f"Agent {agent_id} reset")
            else:
                logger.warning(f"Agent {agent_id} reset returned HTTP {r.status_code}")
        except Exception as e:
            results[agent_id] = {"ok": False, "error": str(e)}
            logger.warning(f"Could not reset {agent_id}: {e}")

    all_ok = all(v["ok"] for v in results.values())
    body = {"ok": all_ok, "results": results}
    return JSONResponse(content=body, status_code=200 if all_ok else 502)
''')

out = src
for i, (old, new) in enumerate(EDITS, 1):
    n = out.count(old)
    if n != 1:
        sys.exit(f"ABORT: edit {i} anchor matched {n} times (need 1); nothing written.\n{old[:200]}")
    out = out.replace(old, new)
compile(out, path, "exec")
open(path, "w", newline="").write(out.replace("\n", "\r\n") if crlf else out)
print(f"OK: {len(EDITS)} edits applied to {path}")
