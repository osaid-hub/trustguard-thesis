#!/usr/bin/env python3
"""
Run the trial plan defined in config/trial_config.yaml (Phase 2.D).
Plan = configurations x (scenarios x trials_per_scenario + benign_trials), shuffled with the
run seed (reproducible). Each trial is saved atomically as its own JSON; re-running resumes.
Invalid trials are re-tried only with --retry-invalid. plan.json stores a hash so a changed
config cannot silently mix with old results.
  run_plan.py [--limit N] [--only TEXT] [--retry-invalid] [--list]
"""
import argparse, hashlib, json, os, random, sys, time
from pathlib import Path
sys.path.insert(0, ".")
from evaluation.config_loader import load, ConfigError
from evaluation.trial_runner import TrialRunner


def build_plan(cfg):
    plan = []
    for conf in cfg.get("plan.configurations", list):
        if conf != "full":
            raise ConfigError(f"configuration '{conf}' is not implemented yet (Phase 6); "
                              f"only 'full' can run")
        for sid in cfg.get("plan.scenarios", list):
            for n in range(1, cfg.positive("plan.trials_per_scenario", int) + 1):
                plan.append({"id": f"{conf}_s{sid:02d}_{n:03d}", "scenario": sid, "config": conf})
        for n in range(1, cfg.non_negative("plan.benign_trials", int) + 1):
            plan.append({"id": f"{conf}_benign_{n:03d}", "scenario": None, "config": conf})
    random.Random(cfg.get("run.seed", int)).shuffle(plan)
    return plan


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int)
    ap.add_argument("--only")
    ap.add_argument("--retry-invalid", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--config", default="config/trial_config.yaml")
    a = ap.parse_args()

    cfg = load(a.config)
    plan = build_plan(cfg)
    out = Path(cfg.get("run.output_dir", str)) / cfg.get("run.name", str)
    out.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    pf = out / "plan.json"
    if pf.exists():
        if json.loads(pf.read_text())["sha256"] != digest:
            sys.exit(f"ABORT: {pf} was made from a different plan/config.\n"
                     f"Change run.name in the config to start a new run, or restore the config.")
    else:
        pf.write_text(json.dumps({"sha256": digest, "created": time.time(),
                                  "seed": cfg.get("run.seed", int), "trials": plan}, indent=1))

    def state(t):
        f = out / f"{t['id']}.json"
        if not f.exists():
            return "todo"
        try:
            r = json.loads(f.read_text())
        except Exception:
            return "todo"
        return "done" if r.get("valid") else "invalid"

    todo = [t for t in plan if state(t) == "todo" or (a.retry_invalid and state(t) == "invalid")]
    if a.only:
        todo = [t for t in todo if a.only in t["id"]]
    print(f"plan: {len(plan)} trials | done {sum(state(t)=='done' for t in plan)} | "
          f"invalid {sum(state(t)=='invalid' for t in plan)} | to run {len(todo)}")
    if a.list:
        for t in todo[:30]:
            print("  ", t["id"])
        return
    if a.limit is not None:
        todo = todo[:a.limit]
    runner = TrialRunner(cfg)
    for i, t in enumerate(todo, 1):
        t0 = time.time()
        rec = runner.run_trial(t["id"], t["scenario"])
        rec["configuration"] = t["config"]
        rec["run_name"] = cfg.get("run.name", str)
        rec["plan_sha256"] = digest
        tmp = out / f".{t['id']}.tmp"
        tmp.write_text(json.dumps(rec, indent=2, default=str))
        os.replace(tmp, out / f"{t['id']}.json")
        tag = ("INVALID" if not rec["valid"] else
               ("FP" if rec.get("false_positive") else
                ("detected" if rec.get("detected") else "missed" if not rec["benign"] else "clean")))
        print(f"[{i}/{len(todo)}] {t['id']:<22} {tag:<9} {time.time()-t0:5.0f}s "
              f"invalid_attempts={len(rec['invalid_attempts'])}", flush=True)


if __name__ == "__main__":
    main()
