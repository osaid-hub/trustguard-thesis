"""Read-only PREVIEW of the proposed dashboard on http://localhost:8011 (live dashboard on :8010 untouched).
Serves index_proposed.html + the v2 replication JSONs; /api/live is proxied from the real files read-only.
Run from the repo root:  venv/bin/python3 <scratchpad>/preview_server.py     (Ctrl+C to stop)"""
import json, os, sys
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
import uvicorn

HERE = Path(__file__).resolve().parent
ROOT = Path.home() / "trustguard"
E = Path.home() / "tg_evidence"
sys.path.insert(0, str(ROOT / "dashboard_v2"))
import server as live_server          # reuse the live /api/live implementation (read-only)

app = FastAPI()
@app.get("/")
def index(): return FileResponse(HERE / "index_proposed.html")
@app.get("/api/trials")
def trials(): return FileResponse(ROOT / "dashboard_v2" / "trials_cache_v2.json", media_type="application/json")
@app.get("/api/results")
def results(): return FileResponse(E / "dashboard_results_repl_v2.json", media_type="application/json")
@app.get("/api/roc")
def roc(): return FileResponse(E / "dashboard_roc_repl_v2.json", media_type="application/json")
@app.get("/api/live")
def live(): return live_server.live()

if __name__ == "__main__":
    print("PREVIEW -> http://localhost:8011  (live dashboard on :8010 is not affected)")
    uvicorn.run(app, host="127.0.0.1", port=8011, log_level="warning")
