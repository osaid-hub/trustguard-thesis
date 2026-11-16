"""
TrustGuard Layer 3 loader (real kernel enforcement, no simulation mode).

Loads layer3_ebpf/enforce/trustguard_enforce.bpf.c (BPF LSM, libbpf CO-RE) with
bpftool, then talks to its pinned maps directly through the bpf() syscall:

    set_agent_tier(ns_id, tier)   MONITOR / THROTTLE / QUARANTINE per agent
    forget_ns(ns_id)              drop a stale namespace (container recreated)
    denial polling                kernel-side denial counters -> callback

If anything required is missing (not root, 'bpf' not in the active LSM list,
no clang/bpftool, compile or load failure) load() returns False. There is
deliberately NO fallback that pretends enforcement is active.

Unloading removes the pins, which detaches the programs: the system fails open.

Thesis: MACS999 - Syed Mohammad Osaid Gilani - 7892883
"""

import ctypes
import os
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional
from loguru import logger

TIER_MONITOR, TIER_THROTTLE, TIER_QUARANTINE = 0, 1, 2
TIER_NAMES = {0: "MONITOR", 1: "THROTTLE", 2: "QUARANTINE"}

# THROTTLE budget per sensitive operation class (exec / connect / file write)
THROTTLE_RATE_PER_S = 5
THROTTLE_BURST = 10

ENFORCE_DIR = Path(__file__).parent / "enforce"
SRC = ENFORCE_DIR / "trustguard_enforce.bpf.c"
OBJ = ENFORCE_DIR / "trustguard_enforce.bpf.o"
VMLINUX_DIR = Path(__file__).parent / "probe"          # holds vmlinux.h
PROG_PIN = "/sys/fs/bpf/tg_enforce"
MAP_PIN = "/sys/fs/bpf/tg_enforce_maps"

# bpf() syscall (x86_64)
_SYS_BPF = 321
_BPF_MAP_LOOKUP_ELEM, _BPF_MAP_UPDATE_ELEM = 1, 2
_BPF_MAP_DELETE_ELEM, _BPF_MAP_GET_NEXT_KEY, _BPF_OBJ_GET = 3, 4, 7
_libc = ctypes.CDLL(None, use_errno=True)


def _bpf(cmd: int, attr: bytes) -> int:
    buf = ctypes.create_string_buffer(attr.ljust(128, b"\0"), 128)
    r = _libc.syscall(_SYS_BPF, cmd, buf, 128)
    if r < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return r


def _obj_get(path: str) -> int:
    p = ctypes.create_string_buffer(path.encode())
    return _bpf(_BPF_OBJ_GET, struct.pack("=QII", ctypes.addressof(p), 0, 0))


class _Map:
    """Thin wrapper over one pinned BPF map with fixed key/value sizes."""

    def __init__(self, path: str, key_size: int, value_size: int):
        self.fd = _obj_get(path)
        self.key_size, self.value_size = key_size, value_size

    def update(self, key: bytes, value: bytes) -> None:
        k = ctypes.create_string_buffer(key, len(key))
        v = ctypes.create_string_buffer(value, len(value))
        _bpf(_BPF_MAP_UPDATE_ELEM, struct.pack(
            "=IIQQQ", self.fd, 0, ctypes.addressof(k), ctypes.addressof(v), 0))

    def lookup(self, key: bytes) -> Optional[bytes]:
        k = ctypes.create_string_buffer(key, len(key))
        v = ctypes.create_string_buffer(self.value_size)
        try:
            _bpf(_BPF_MAP_LOOKUP_ELEM, struct.pack(
                "=IIQQQ", self.fd, 0, ctypes.addressof(k), ctypes.addressof(v), 0))
        except OSError:
            return None
        return v.raw

    def delete(self, key: bytes) -> None:
        k = ctypes.create_string_buffer(key, len(key))
        _bpf(_BPF_MAP_DELETE_ELEM, struct.pack(
            "=IIQQ", self.fd, 0, ctypes.addressof(k), 0))

    def keys(self) -> List[bytes]:
        out, cur = [], None
        while True:
            nxt = ctypes.create_string_buffer(self.key_size)
            if cur is None:
                kp = 0
            else:
                kbuf = ctypes.create_string_buffer(cur, len(cur))
                kp = ctypes.addressof(kbuf)
            try:
                _bpf(_BPF_MAP_GET_NEXT_KEY, struct.pack(
                    "=IIQQ", self.fd, 0, kp, ctypes.addressof(nxt)))
            except OSError:
                return out
            cur = nxt.raw
            out.append(cur)

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass


class TrustGuardLoader:
    def __init__(self,
                 bpf_src_path: str = None,          # kept for compatibility
                 event_callback: Optional[Callable] = None,
                 denial_callback: Optional[Callable] = None):
        self.event_callback = event_callback        # unused until Phase 3.3
        self.denial_callback = denial_callback
        self.loaded = False
        self.running = False
        self._thread: Optional[threading.Thread] = None
        self._tiers: Dict[int, int] = {}
        self._denials: Dict[int, tuple] = {}        # ns -> (exec, connect, write)
        self._m_tier: Optional[_Map] = None
        self._m_deny: Optional[_Map] = None
        self._m_cfg: Optional[_Map] = None
        self._update_us: List[float] = []           # real map-update latencies

    # ------------------------------------------------------------------
    def _run(self, cmd: List[str]) -> subprocess.CompletedProcess:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60)

    def load(self) -> bool:
        try:
            if os.geteuid() != 0:
                logger.error("Layer 3 needs root (run TrustGuard with sudo)")
                return False
            lsm = Path("/sys/kernel/security/lsm").read_text()
            if "bpf" not in lsm.split(","):
                logger.error(f"BPF LSM is not active (lsm={lsm.strip()})")
                return False
            if not SRC.exists():
                logger.error(f"enforcement source missing: {SRC}")
                return False

            if not OBJ.exists() or OBJ.stat().st_mtime < SRC.stat().st_mtime:
                logger.info("Compiling enforcement program")
                r = self._run(["clang", "-g", "-O2", "-target", "bpf",
                               "-D__TARGET_ARCH_x86", f"-I{VMLINUX_DIR}",
                               "-c", str(SRC), "-o", str(OBJ)])
                if r.returncode != 0:
                    logger.error(f"clang failed:\n{r.stderr[-1500:]}")
                    return False

            self._run(["rm", "-rf", PROG_PIN, MAP_PIN])
            r = self._run(["bpftool", "prog", "loadall", str(OBJ), PROG_PIN,
                           "autoattach", "pinmaps", MAP_PIN])
            if r.returncode != 0:
                logger.error(f"bpftool loadall failed:\n{r.stderr[-1500:]}")
                return False

            self._m_tier = _Map(f"{MAP_PIN}/agent_tier", 8, 4)
            self._m_deny = _Map(f"{MAP_PIN}/deny_counts", 8, 24)
            self._m_cfg = _Map(f"{MAP_PIN}/throttle_cfg_map", 4, 16)
            self._m_cfg.update(struct.pack("=I", 0),
                               struct.pack("=QQ", THROTTLE_RATE_PER_S,
                                           THROTTLE_BURST))
            self.loaded = True
            logger.success("Layer 3 enforcement loaded: bprm_check_security, "
                           "socket_connect, file_open (BPF LSM)")
            logger.info(f"THROTTLE budget: {THROTTLE_RATE_PER_S}/s, "
                        f"burst {THROTTLE_BURST}")
            return True
        except Exception as e:
            logger.error(f"Layer 3 load failed: {e}")
            return False

    def unload(self) -> None:
        for m in (self._m_tier, self._m_deny, self._m_cfg):
            if m:
                m.close()
        self._m_tier = self._m_deny = self._m_cfg = None
        self._run(["rm", "-rf", PROG_PIN, MAP_PIN])   # detaches the programs
        self.loaded = False
        logger.info("Layer 3 enforcement unloaded (system fails open)")

    # ------------------------------------------------------------------
    def set_agent_tier(self, ns_id: int, tier: int) -> bool:
        """Push a tier to the kernel. Skips the syscall if unchanged."""
        if tier not in TIER_NAMES or not ns_id:
            logger.error(f"Invalid tier/ns: {tier}/{ns_id}")
            return False
        if not self.loaded:
            logger.error("set_agent_tier called but Layer 3 is not loaded")
            return False
        previous = self._tiers.get(ns_id, TIER_MONITOR)
        if ns_id in self._tiers and previous == tier:
            return True
        try:
            t0 = time.perf_counter()
            self._m_tier.update(struct.pack("=Q", ns_id), struct.pack("=I", tier))
            self._update_us.append((time.perf_counter() - t0) * 1e6)
            self._update_us = self._update_us[-2000:]
        except OSError as e:
            logger.error(f"Failed to update tier map: {e}")
            return False
        self._tiers[ns_id] = tier
        if previous != tier:
            logger.warning(f"TIER CHANGE | ns_id={ns_id} | "
                           f"{TIER_NAMES[previous]} -> {TIER_NAMES[tier]}")
        return True

    def get_agent_tier(self, ns_id: int) -> int:
        return self._tiers.get(ns_id, TIER_MONITOR)

    def forget_ns(self, ns_id: int) -> None:
        """Remove a stale namespace (container recreated)."""
        if self.loaded:
            try:
                self._m_tier.delete(struct.pack("=Q", ns_id))
            except OSError:
                pass
        self._tiers.pop(ns_id, None)
        self._denials.pop(ns_id, None)

    def reset_all(self) -> None:
        for ns in list(self._tiers):
            self.set_agent_tier(ns, TIER_MONITOR)

    # ------------------------------------------------------------------
    def read_denials(self) -> Dict[int, tuple]:
        """Cumulative (exec, connect, write) denials per namespace."""
        out = {}
        if not self.loaded:
            return out
        for k in self._m_deny.keys():
            v = self._m_deny.lookup(k)
            if v:
                out[struct.unpack("=Q", k)[0]] = struct.unpack("=QQQ", v[:24])
        return out

    def _poll_loop(self) -> None:
        while self.running:
            try:
                self._poll_once()
            except Exception as e:
                logger.error(f"denial poll error: {e}")
            time.sleep(1.0)

    def _poll_once(self) -> None:
        now = self.read_denials()
        for ns, cur in now.items():
            prev = self._denials.get(ns, (0, 0, 0))
            delta = tuple(c - p for c, p in zip(cur, prev))
            if any(d > 0 for d in delta) and self.denial_callback:
                self.denial_callback({
                    "net_ns_id": ns,
                    "tier": TIER_NAMES.get(self._tiers.get(ns, 0), "MONITOR"),
                    "exec": delta[0], "connect": delta[1], "write": delta[2],
                    "cumulative": {"exec": cur[0], "connect": cur[1],
                                   "write": cur[2]},
                    "timestamp_ns": time.time_ns(),
                })
            self._denials[ns] = cur

    def start_event_listener(self) -> None:
        self.running = True
        self._thread = threading.Thread(target=self._poll_loop, daemon=True,
                                        name="TrustGuard-L3-denials")
        self._thread.start()
        logger.info("Layer 3 denial poller started (1 s)")

    def stop_event_listener(self) -> None:
        self.running = False
        if self._thread:
            self._thread.join(timeout=5)
        if self.loaded:
            self.unload()
        logger.info("Layer 3 stopped")

    # ------------------------------------------------------------------
    def get_status(self) -> Dict:
        lat = sorted(self._update_us)
        return {
            "loaded": self.loaded,
            "mode": "kernel-bpf-lsm",
            "listener_running": self.running,
            "agents_tracked": len(self._tiers),
            "current_tiers": {str(n): TIER_NAMES[t]
                              for n, t in self._tiers.items()},
            "map_update_us": {
                "n": len(lat),
                "median": lat[len(lat) // 2] if lat else None,
                "max": lat[-1] if lat else None,
            },
        }
