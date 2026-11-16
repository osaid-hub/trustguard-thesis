#!/usr/bin/env python3
"""Part 2.A check: validate config/trial_config.yaml, discover every endpoint
from Docker, and test that each service answers. Nothing is assumed."""
import json, sys, time
from pathlib import Path
sys.path.insert(0, ".")
import httpx
from evaluation.config_loader import load, discover_endpoints, ConfigError

def main() -> int:
    try:
        cfg = load()
        eps = discover_endpoints(cfg)
    except ConfigError as e:
        print("CONFIG ERROR:", e); return 2
    bad = 0
    print(f"config OK: run '{cfg.get('run.name')}', seed {cfg.get('run.seed')}, "
          f"{len(cfg.agents)} agents, scenarios {cfg.get('plan.scenarios')}")
    print("\nendpoints discovered from Docker:")
    for name, url in eps.items():
        try:
            r = httpx.get(f"{url}/health", timeout=3.0)
            ok = r.status_code == 200
            print(f"  {name:13s} {url:24s} /health -> {r.status_code}")
        except Exception as e:
            ok = False; print(f"  {name:13s} {url:24s} /health -> FAILED ({e})")
        bad += (not ok)
    sf = Path(cfg.get("paths.status_file"))
    print("\nTrustGuard status file:", sf)
    if not sf.exists():
        print("  not found -> TrustGuard (main.py) is not running"); bad += 1
    else:
        d = json.loads(sf.read_text()); age = time.time() - d.get("timestamp", 0)
        fresh = age <= cfg.get("trial.status_max_age_seconds", float)
        print(f"  cycle {d.get('cycle')}, age {age:.0f}s -> "
              f"{'FRESH' if fresh else 'STALE (main.py not running)'}")
        bad += (not fresh)
        print(f"  tiers: {d.get('tiers')}")
    print("\nRESULT:", "ALL OK" if not bad else f"{bad} problem(s)")
    return 0 if not bad else 1

sys.exit(main())
