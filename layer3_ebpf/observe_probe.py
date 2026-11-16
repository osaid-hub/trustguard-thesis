"""
TrustGuard Layer 3 observation probe - user-space side (Phase 3.C).

Loads layer3_ebpf/observe/trustguard_observe.bpf.c (observe only: it cannot deny
anything) and turns its cumulative kernel counters into per-window deltas:

    probe.watch({ns_id, ...})   which network namespaces to measure
    probe.poll()                {ns_id: {"syscalls": {id: n},
                                         "net":      {(peer_ip, dir): bytes},
                                         "files":    {prefix: n}}}
                                dir: 0 = sent by the agent, 1 = received

The first poll after a namespace is added only takes a snapshot (its counters
include everything since the probe attached), so no namespace ever reports a
delta covering an unknown period.

discover_monitor_ips() asks Docker for the gateway address of each agent's
network; TrustGuard's own telemetry polls arrive from there.

Unloading removes the pins, which detaches the programs.

Thesis: MACS999 - Syed Mohammad Osaid Gilani - 7892883
"""

import os
import socket
import struct
import subprocess
from pathlib import Path
from typing import Dict, Iterable, Optional, Set

from loguru import logger

from layer3_ebpf.trustguard_loader import _Map

OBSERVE_DIR = Path(__file__).parent / "observe"
SRC = OBSERVE_DIR / "trustguard_observe.bpf.c"
OBJ = OBSERVE_DIR / "trustguard_observe.bpf.o"
VMLINUX_DIR = Path(__file__).parent / "probe"          # holds vmlinux.h
PROG_PIN = "/sys/fs/bpf/tg_observe"
MAP_PIN = "/sys/fs/bpf/tg_observe_maps"

PREFIX_LEN = 48
SYS_KEY, NET_KEY, FILE_KEY = 16, 16, 8 + PREFIX_LEN


def discover_monitor_ips(container_names: Iterable[str]) -> Set[str]:
    """Gateway IPs of the networks the given containers are attached to."""
    ips: Set[str] = set()
    for name in container_names:
        r = subprocess.run(
            ["docker", "inspect", "-f",
             "{{range .NetworkSettings.Networks}}{{.Gateway}} {{end}}", name],
            capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            raise RuntimeError(f"docker inspect {name} failed: {r.stderr.strip()}")
        ips.update(x for x in r.stdout.split() if x)
    return ips


def container_netns_inode(name: str) -> int:
    """Inode number of a container's network namespace (what the probe keys on)."""
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", name],
                       capture_output=True, text=True, timeout=10)
    pid = int(r.stdout.strip())
    if pid <= 0:
        raise RuntimeError(f"container {name} is not running")
    return os.stat(f"/proc/{pid}/ns/net").st_ino


class ObserveProbe:
    def __init__(self):
        self.loaded = False
        self._m_watch: Optional[_Map] = None
        self._m_sys: Optional[_Map] = None
        self._m_net: Optional[_Map] = None
        self._m_file: Optional[_Map] = None
        self._watched: Set[int] = set()
        self._primed: Set[int] = set()
        self._prev: Dict[tuple, int] = {}

    # ------------------------------------------------------------------
    def _run(self, cmd):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60)

    def load(self) -> bool:
        try:
            if os.geteuid() != 0:
                logger.error("Observation probe needs root")
                return False
            if not SRC.exists():
                logger.error(f"probe source missing: {SRC}")
                return False
            if not OBJ.exists() or OBJ.stat().st_mtime < SRC.stat().st_mtime:
                logger.info("Compiling observation probe")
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
            self._m_watch = _Map(f"{MAP_PIN}/watch", 8, 1)
            self._m_sys = _Map(f"{MAP_PIN}/sys_counts", SYS_KEY, 8)
            self._m_net = _Map(f"{MAP_PIN}/net_bytes", NET_KEY, 8)
            self._m_file = _Map(f"{MAP_PIN}/file_prefix", FILE_KEY, 8)
            self.loaded = True
            logger.success("Observation probe loaded: sys_enter, tcp_sendmsg, "
                           "tcp_cleanup_rbuf, openat (observe only)")
            return True
        except Exception as e:
            logger.error(f"Observation probe load failed: {e}")
            return False

    def unload(self) -> None:
        for m in (self._m_watch, self._m_sys, self._m_net, self._m_file):
            if m:
                m.close()
        self._m_watch = self._m_sys = self._m_net = self._m_file = None
        self._run(["rm", "-rf", PROG_PIN, MAP_PIN])
        self.loaded = False
        self._watched.clear(); self._primed.clear(); self._prev.clear()
        logger.info("Observation probe unloaded")

    # ------------------------------------------------------------------
    def watch(self, ns_ids: Iterable[int]) -> None:
        """Make the kernel measure exactly these namespaces."""
        want = {int(n) for n in ns_ids if n}
        for ns in want - self._watched:
            self._m_watch.update(struct.pack("=Q", ns), b"\x01")
        for ns in self._watched - want:
            self.forget_ns(ns)
        self._watched = want

    def forget_ns(self, ns: int) -> None:
        """Stop measuring a namespace and drop its counters."""
        try:
            self._m_watch.delete(struct.pack("=Q", ns))
        except OSError:
            pass
        for m in (self._m_sys, self._m_net, self._m_file):
            for k in m.keys():
                if struct.unpack_from("=Q", k)[0] == ns:
                    try:
                        m.delete(k)
                    except OSError:
                        pass
        self._primed.discard(ns)
        self._prev = {k: v for k, v in self._prev.items() if k[1] != ns}
        self._watched.discard(ns)

    # ------------------------------------------------------------------
    @staticmethod
    def _read_all(m: _Map) -> Dict[bytes, int]:
        out = {}
        for k in m.keys():
            v = m.lookup(k)
            if v is not None:
                out[k] = struct.unpack("=Q", v[:8])[0]
        return out

    def _delta(self, kind: str, ns: int, ident, cur: int) -> int:
        key = (kind, ns, ident)
        prev = self._prev.get(key, 0)
        self._prev[key] = cur
        return cur - prev if cur >= prev else cur

    def poll(self) -> Dict[int, dict]:
        """Per-namespace deltas since the previous poll (see module doc)."""
        cur_sys = self._read_all(self._m_sys)
        cur_net = self._read_all(self._m_net)
        cur_file = self._read_all(self._m_file)

        result: Dict[int, dict] = {}
        for ns in self._watched:
            first = ns not in self._primed
            entry = {"syscalls": {}, "net": {}, "files": {}}
            for k, v in cur_sys.items():
                kns, sid, _ = struct.unpack("=QII", k)
                if kns == ns:
                    d = self._delta("sys", ns, sid, v)
                    if d:
                        entry["syscalls"][sid] = d
            for k, v in cur_net.items():
                kns, peer, direction = struct.unpack("=QII", k)
                if kns == ns:
                    ip = socket.inet_ntoa(struct.pack("=I", peer))
                    d = self._delta("net", ns, (ip, direction), v)
                    if d:
                        entry["net"][(ip, direction)] = d
            for k, v in cur_file.items():
                kns = struct.unpack_from("=Q", k)[0]
                if kns == ns:
                    prefix = k[8:].split(b"\0", 1)[0].decode("utf-8", "replace")
                    d = self._delta("file", ns, prefix, v)
                    if d:
                        entry["files"][prefix] = d
            self._primed.add(ns)
            if not first:
                result[ns] = entry
        return result
