# Adds a peer-novelty term to f5: fraction of bytes_sent to baseline-unseen peers.
# Baseline set is frozen at warm-up end; novelty = bytes to peers not in that set
# divided by total bytes_sent in the window. 0 when all peers are known.
import re, pathlib
p = pathlib.Path("layer2_trust/feature_extractor.py")
src = p.read_text()
if "baseline_peers" in src:
    print("ABORT: already patched"); raise SystemExit
# ... (full insertion follows once you confirm the f5 method name in your copy)
print("ready — paste your current f5 method and I'll give the exact edit")
