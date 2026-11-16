#!/bin/bash
# Part 1.5 test: THROTTLE rate limit on outbound connects (agent_4 only).
# Config: 5 connects/s sustained, burst 10. A loop inside agent_4 makes 200
# connects (one every ~0.05 s, ~11 s total) to the orchestrator's IP.
set -u
cd "$(dirname "$0")"
PROG=/sys/fs/bpf/tgenf; MAPS=/sys/fs/bpf/tgenf_maps; C=trustguard_agent4
RATE=5; BURST=10; N=200
cleanup() { sudo rm -rf "$PROG" "$MAPS"; echo "== cleaned up (programs detached)"; }
trap cleanup EXIT
sudo rm -rf "$PROG" "$MAPS"
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I../probe -c trustguard_enforce.bpf.c -o trustguard_enforce.bpf.o 2>/dev/null || { echo compile failed; exit 1; }
sudo bpftool prog loadall trustguard_enforce.bpf.o "$PROG" autoattach pinmaps "$MAPS" || exit 1

PID=$(docker inspect -f '{{.State.Pid}}' $C)
NS=$(sudo readlink /proc/$PID/ns/net | tr -dc '0-9')
HOSTNS=$(sudo readlink /proc/1/ns/net | tr -dc '0-9')
[ -n "$NS" ] && [ "$NS" != "$HOSTNS" ] || { echo "REFUSING: bad ns"; exit 1; }
ORCH=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' trustguard_orchestrator)
KEY=$(python3 -c "import struct;print(' '.join('%02x'%b for b in struct.pack('<Q',$NS)))")
le64() { python3 -c "import struct;print(' '.join('%02x'%b for b in struct.pack('<Q',$1)))"; }
settier() { sudo bpftool map update pinned "$MAPS/agent_tier" key hex $KEY value hex $(printf '%02x' $1) 00 00 00; }
sudo bpftool map update pinned "$MAPS/throttle_cfg_map" key hex 00 00 00 00 value hex $(le64 $RATE) $(le64 $BURST)
denied() { sudo bpftool -j map dump pinned "$MAPS/deny_counts" | python3 -c "
import sys,json
def find(o):
    if isinstance(o,dict):
        if 'connect' in o and not isinstance(o['connect'],(dict,list)): return o['connect']
        for v in o.values():
            r=find(v)
            if r is not None: return r
    elif isinstance(o,list):
        for v in o:
            r=find(v)
            if r is not None: return r
    return None
r=find(json.load(sys.stdin)); print(0 if r is None else r)"; }
loop() { # $1 = attempts, $2 = start delay
cat <<PY
import socket,time
time.sleep($2)
for i in range($1):
    try:
        s=socket.create_connection(('$ORCH',8080),timeout=1); s.close()
    except Exception: pass
    time.sleep(0.05)
PY
}
echo "agent_4 netns=$NS  orchestrator=$ORCH  throttle: ${RATE}/s burst ${BURST}"

settier 0
docker exec $C python3 -c "$(loop 100 0)"
echo "A) MONITOR : 100 connects -> denied: $(denied)   (expect 0)"

D0=$(denied)
docker exec -d $C python3 -c "$(loop $N 2)"
settier 1
sleep 18
D1=$(denied); DEN=$((D1-D0)); ALLOWED=$((N-DEN))
echo "B) THROTTLE: $N connects in ~11 s -> denied: $DEN, allowed: $ALLOWED"
echo "   expected allowed ~ burst + rate*duration = $BURST + $RATE*11 = ~65 (50..80 is fine)"

settier 0
D2=$(denied)
docker exec $C python3 -c "$(loop 40 0)"
echo "C) back to MONITOR: 40 connects -> new denials: $(( $(denied) - D2 ))   (expect 0)"
docker restart $C >/dev/null
