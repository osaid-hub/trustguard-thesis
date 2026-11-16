"""
TrustGuard FastAPI Backend
REST API + WebSocket for real-time trust score streaming
Connects Layer 2 trust scores to React dashboard
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pathlib import Path
import json
import asyncio
import time

app = FastAPI(title="TrustGuard API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

AUDIT_LOG    = Path("logs/audit_log.json")
RESULTS_PATH = Path("evaluation/logs/results_summary.json")

# ── REST Endpoints ──

@app.get("/api/health")
def health():
    return {"status": "running", "timestamp": time.time()}

@app.get("/api/trust_scores")
def get_trust_scores():
    """Latest trust score per agent."""
    if not AUDIT_LOG.exists():
        return {"agents": {}}
    latest = {}
    with open(AUDIT_LOG) as f:
        for line in f:
            try:
                entry = json.loads(line)
                if entry.get("event_type") == "TRUST_SCORE":
                    agent = entry["agent_id"]
                    latest[agent] = {
                        "agent_id":  agent,
                        "T_score":   round(entry.get("T_score", 0), 4),
                        "A_IF":      round(entry.get("A_IF", 0), 4),
                        "D_LSTM":    round(entry.get("D_LSTM", 0), 4),
                        "tier":      entry.get("tier", "MONITOR"),
                        "timestamp": entry.get("timestamp_iso", ""),
                        "alpha":     entry.get("alpha", 0.5)
                    }
            except Exception:
                continue
    return {"agents": latest}

@app.get("/api/enforcement_events")
def get_enforcement_events(limit: int = 50):
    """Recent enforcement tier changes."""
    if not AUDIT_LOG.exists():
        return {"events": []}
    events = []
    with open(AUDIT_LOG) as f:
        for line in f:
            try:
                entry = json.loads(line)
                if entry.get("event_type") == "ENFORCEMENT_CHANGE":
                    events.append({
                        "agent_id":  entry["agent_id"],
                        "from_tier": entry.get("from_tier", ""),
                        "to_tier":   entry.get("to_tier", ""),
                        "T_score":   round(entry.get("T_score", 0), 4),
                        "timestamp": entry.get("timestamp_iso", ""),
                        "reason":    entry.get("reason", "")
                    })
            except Exception:
                continue
    return {"events": events[-limit:]}

@app.get("/api/trust_history")
def get_trust_history(agent_id: str = None, limit: int = 100):
    """Trust score history for timeline chart."""
    if not AUDIT_LOG.exists():
        return {"history": []}
    history = []
    with open(AUDIT_LOG) as f:
        for line in f:
            try:
                entry = json.loads(line)
                if entry.get("event_type") == "TRUST_SCORE":
                    if agent_id is None or entry.get("agent_id") == agent_id:
                        history.append({
                            "agent_id":  entry["agent_id"],
                            "T_score":   round(entry.get("T_score", 0), 4),
                            "A_IF":      round(entry.get("A_IF", 0), 4),
                            "D_LSTM":    round(entry.get("D_LSTM", 0), 4),
                            "tier":      entry.get("tier", "MONITOR"),
                            "timestamp": entry.get("timestamp_iso", ""),
                            "entry_id":  entry.get("entry_id", 0)
                        })
            except Exception:
                continue
    return {"history": history[-limit:]}

@app.get("/api/evaluation_results")
def get_evaluation_results():
    """Final evaluation metrics."""
    if not RESULTS_PATH.exists():
        return {"error": "No results yet — run statistical_analysis.py first"}
    with open(RESULTS_PATH) as f:
        return json.load(f)

@app.get("/api/audit_log")
def get_audit_log(limit: int = 100):
    """Recent audit log entries."""
    if not AUDIT_LOG.exists():
        return {"entries": [], "total": 0}
    entries = []
    with open(AUDIT_LOG) as f:
        for line in f:
            try:
                entries.append(json.loads(line))
            except Exception:
                continue
    return {"entries": entries[-limit:], "total": len(entries)}

@app.get("/api/system_status")
def get_system_status():
    """Overall system health summary."""
    if not AUDIT_LOG.exists():
        return {"running": False}
    entries = []
    with open(AUDIT_LOG) as f:
        for line in f:
            try:
                entries.append(json.loads(line))
            except Exception:
                continue
    total = len(entries)
    latest_ts = entries[-1].get("timestamp_iso", "") if entries else ""
    tiers = {}
    for entry in reversed(entries):
        if entry.get("event_type") == "TRUST_SCORE":
            agent = entry["agent_id"]
            if agent not in tiers:
                tiers[agent] = entry.get("tier", "MONITOR")
        if len(tiers) == 4:
            break
    return {
        "running":      True,
        "total_entries": total,
        "latest_event": latest_ts,
        "agent_tiers":  tiers
    }


@app.post("/api/inject_attack")
def inject_attack(agent_id: str = "agent_2", attack_type: int = 7, burst_count: int = 60):
    """Proxy attack injection to Docker agent for dashboard demo."""
    import httpx
    port_map = {"agent_1": 8081, "agent_2": 8082, "agent_3": 8083, "agent_4": 8084}
    port = port_map.get(agent_id, 8082)
    try:
        r = httpx.post(
            f"http://localhost:{port}/inject_compromise",
            json={"type": f"attack_{attack_type}", "burst_count": burst_count},
            timeout=5.0
        )
        return r.json()
    except Exception as e:
        return {"error": str(e)}


@app.get("/api/live_metrics")
def get_live_metrics():
    """Compute metrics LIVE from oracle_log — always current."""
    oracle_path = Path("evaluation/logs/oracle_log.json")
    if not oracle_path.exists():
        return {"error": "No evaluation data yet"}
    
    with open(oracle_path) as f:
        data = json.load(f)
    
    trials = data.get("trials", data) if isinstance(data, dict) else data
    complete = [t for t in trials if t.get("status") == "complete"]
    
    if not complete:
        return {"error": "No completed trials"}
    
    systems = ["TrustGuard", "AgentSight_baseline", "BlockA2A_baseline",
               "BlindGuard_baseline", "NoDefence_baseline"]
    
    metrics = {}
    for sys in systems:
        s = [t for t in complete if t["system"] == sys]
        attack = [t for t in s if not t.get("is_benign")]
        benign = [t for t in s if t.get("is_benign")]
        detected = [t for t in attack if t.get("detected")]
        fp = [t for t in benign if t.get("false_positive")]
        ttd_list = [t["ttd_seconds"] for t in detected if t.get("ttd_seconds")]
        
        tp = len(detected)
        fn = len(attack) - tp
        fp_count = len(fp)
        tn = len(benign) - fp_count
        
        tpr = tp / max(len(attack), 1)
        fpr = fp_count / max(len(benign), 1)
        precision = tp / max(tp + fp_count, 1)
        f1 = 2 * precision * tpr / max(precision + tpr, 0.001)
        mean_ttd = sum(ttd_list) / len(ttd_list) if ttd_list else 0
        
        metrics[sys] = {
            "TP": tp, "FN": fn, "FP": fp_count, "TN": tn,
            "TPR": round(tpr, 4), "FPR": round(fpr, 4),
            "Precision": round(precision, 4), "F1": round(f1, 4),
            "Mean_TTD": round(mean_ttd, 1),
            "n_trials": len(s)
        }
    
    # Per-attack breakdown
    attack_matrix = {}
    for i in range(1, 11):
        key = f"attack_{i:02d}"
        row = {}
        for sys in systems:
            at = [t for t in complete if t["system"] == sys 
                  and t.get("attack_type") == i and not t.get("is_benign")]
            det = [t for t in at if t.get("detected")]
            row[sys] = round(len(det) / max(len(at), 1), 2)
        attack_matrix[key] = row
    
    return {
        "metrics": metrics,
        "attack_matrix": attack_matrix,
        "total_trials": len(complete),
        "status": "live"
    }

# ── WebSocket ──

class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, data: dict):
        for ws in self.active.copy():
            try:
                await ws.send_json(data)
            except Exception:
                self.disconnect(ws)

manager = ConnectionManager()

@app.websocket("/ws/trust_scores")
async def websocket_trust_scores(websocket: WebSocket):
    """
    Real-time WebSocket stream — pushes trust score updates
    every 2 seconds when new audit log entries appear.
    """
    await manager.connect(websocket)
    last_size = 0
    try:
        while True:
            if AUDIT_LOG.exists():
                current_size = AUDIT_LOG.stat().st_size
                if current_size > last_size:
                    latest = {}
                    enforcement = []
                    with open(AUDIT_LOG) as f:
                        for line in f:
                            try:
                                entry = json.loads(line)
                                if entry.get("event_type") == "TRUST_SCORE":
                                    latest[entry["agent_id"]] = {
                                        "T_score":  round(entry.get("T_score",0),4),
                                        "A_IF":     round(entry.get("A_IF",0),4),
                                        "D_LSTM":   round(entry.get("D_LSTM",0),4),
                                        "tier":     entry.get("tier","MONITOR"),
                                        "timestamp":entry.get("timestamp_iso","")
                                    }
                                elif entry.get("event_type") == "ENFORCEMENT_CHANGE":
                                    enforcement.append({
                                        "agent_id":  entry["agent_id"],
                                        "from_tier": entry.get("from_tier",""),
                                        "to_tier":   entry.get("to_tier",""),
                                        "T_score":   round(entry.get("T_score",0),4),
                                        "timestamp": entry.get("timestamp_iso","")
                                    })
                            except Exception:
                                continue
                    if latest:
                        await websocket.send_json({
                            "type":        "trust_update",
                            "agents":      latest,
                            "enforcement": enforcement[-5:],
                            "timestamp":   time.time()
                        })
                    last_size = current_size
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        manager.disconnect(websocket)
