"""
TrustGuard Enforcement Maps
Manages eBPF maps that store per-agent enforcement tier decisions.

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""
from loguru import logger

TIER_MONITOR    = 0
TIER_THROTTLE   = 1
TIER_QUARANTINE = 2

TIER_NAMES = {0: "MONITOR", 1: "THROTTLE", 2: "QUARANTINE"}
TIER_INTS  = {"MONITOR": 0, "THROTTLE": 1, "QUARANTINE": 2}

QUARANTINE_BLOCKED_SYSCALLS = {59, 322, 41, 42, 2, 257, 86, 263}

def tier_to_int(tier_name: str) -> int:
    return TIER_INTS.get(tier_name, TIER_MONITOR)

def int_to_tier(tier_int: int) -> str:
    return TIER_NAMES.get(tier_int, "MONITOR")

def get_blocked_syscall_bitmask(tier: str) -> int:
    if tier != "QUARANTINE":
        return 0
    bitmask = 0
    for sid in QUARANTINE_BLOCKED_SYSCALLS:
        bitmask |= (1 << (sid % 64))
    return bitmask

class EnforcementMapManager:
    """Manages eBPF enforcement map state per agent namespace."""
    def __init__(self):
        self._tier_map: dict = {}
        self._blocked:  dict = {}
        logger.info("EnforcementMapManager initialised")

    def set_agent_tier(self, ns_id: int, tier: str) -> None:
        self._tier_map[ns_id] = tier_to_int(tier)
        self._blocked[ns_id]  = get_blocked_syscall_bitmask(tier)
        if tier != "MONITOR":
            logger.warning(f"EnforcementMap: ns_id={ns_id} → {tier}")

    def get_agent_tier(self, ns_id: int) -> str:
        return int_to_tier(self._tier_map.get(ns_id, TIER_MONITOR))

    def get_all_tiers(self) -> dict:
        return {ns_id: int_to_tier(t) for ns_id, t in self._tier_map.items()}

    def reset_all(self) -> None:
        for ns_id in list(self._tier_map.keys()):
            self._tier_map[ns_id] = TIER_MONITOR
            self._blocked[ns_id]  = 0
        logger.info("EnforcementMapManager: all agents reset to MONITOR")
