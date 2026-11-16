import importlib.util, random, subprocess, sys, tempfile, os
sys.path.insert(0, os.getcwd())
from loguru import logger; logger.remove()

old_src = subprocess.check_output(
    ["git", "show", "phase6-final:layer2_trust/policy_translator.py"]).decode()
tmp = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False)
tmp.write(old_src); tmp.close()
spec = importlib.util.spec_from_file_location("old_pt", tmp.name)
old = importlib.util.module_from_spec(spec); spec.loader.exec_module(old)
from layer2_trust.policy_translator import PolicyTranslator as New

P = dict(theta_high=0.77, theta_low=0.35, hold_period=10, ema_beta=0.6)
rng = random.Random(0); mism = 0
for trial in range(2000):
    a, b = old.PolicyTranslator(**P), New(**P)
    t = 0.0
    for _ in range(40):
        s = rng.choice([rng.uniform(0.8, 1.0), rng.uniform(0.0, 0.8)])
        t += 10.0
        if a.update("x", s, t) != b.update("x", s, t):
            mism += 1; break
print(f"[1] k=0 vs phase6-final: {mism} mismatching sequences of 2000 "
      f"-> {'PASS' if mism == 0 else 'FAIL'}")

def run(seq, **kw):
    p = New(**{**P, **kw}); out = []
    for i, s in enumerate(seq):
        out.append(p.update("x", s, 10.0 * (i + 1))[0])
    return out

brief = [1, 1, 0.1, 1, 0.1, 1, 1, 1, 1, 1]
spike = [1, 1, 0.0, 1, 1, 1, 1, 1, 1, 1]
print("[2] brief w/ gap, strict :", "THROTTLE" in run(brief, ema_beta=0.0) and "detected" or "missed")
print("[2] brief w/ gap, 2-of-3 :", "THROTTLE" in run(brief, ema_beta=0.0, escalation_k=2, escalation_n=3) and "detected" or "missed")
print("[3] single spike, 2-of-3 :", "THROTTLE" in run(spike, ema_beta=0.0, escalation_k=2, escalation_n=3) and "ESCALATED (bad)" or "ignored (good)")
os.unlink(tmp.name)
