"""TrustGuard demo dashboard (read-only). Port 8010."""
import json, os, time
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
import uvicorn

ROOT = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
E = Path(os.path.expanduser("~/tg_evidence"))
app = FastAPI(title="TrustGuard Demo")

def _json(p, d):
    try: return json.load(open(p))
    except Exception: return d

def _tail(path, nbytes=600000):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2); sz = f.tell(); f.seek(max(0, sz - nbytes))
            return f.read().decode("utf-8", "ignore").splitlines()[1:]
    except Exception:
        return []

@app.get("/")
def index(): return FileResponse(HERE / "index.html")
@app.get("/api/trials")
def trials(): return _json(HERE / "trials_cache_v2.json", {"trials": [], "n": 0})
@app.get("/api/results")
def results(): return _json(E / "dashboard_results_repl_v2.json", {})
@app.get("/api/roc")
def roc(): return _json(E / "dashboard_roc_repl_v2.json", {})

@app.get("/api/live")
def live():
    s = _json(ROOT / "logs" / "tg_status.json", {})
    if s:
        s["_age_s"] = round(time.time() - s.get("timestamp", 0), 1); s["_stale"] = s["_age_s"] > 30
    hist = {}; events = []; prev = {}
    for l in _tail(ROOT / "logs" / "scores.jsonl"):
        try: r = json.loads(l)
        except Exception: continue
        if r.get("in_grace"): continue
        a = r["agent_id"]
        hist.setdefault(a, []).append({"t": round(r["ts"], 1), "T": round(r["T_score"], 3),
            "A": round(r["A_IF"], 3), "D": round(r["D_LSTM"], 3), "tier": r["tier"]})
        if a in prev and prev[a] != r["tier"]:
            events.append({"agent": a, "from": prev[a], "to": r["tier"], "ts": r["ts"]})
        prev[a] = r["tier"]
    for a in hist: hist[a] = hist[a][-60:]
    s["history"] = hist; s["events"] = events[-40:]
    return JSONResponse(s)

if __name__ == "__main__":
    print("dashboard -> http://localhost:8010")
    uvicorn.run(app, host="0.0.0.0", port=8010, log_level="warning")
