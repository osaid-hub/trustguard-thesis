#!/bin/bash
# Part 1.4 test: real QUARANTINE enforcement on ONE agent container (agent_4).
# Loads the enforcement program, quarantines agent_4, checks what is denied and
# what still works, then restores everything. Removing the pins on exit
# detaches the programs, so nothing stays in the kernel afterwards.
set -u
cd "$(dirname "$0")"
PROG=/sys/fs/bpf/tgenf; MAPS=/sys/fs/bpf/tgenf_maps
C=trustguard_agent4
cleanup() { sudo rm -rf "$PROG" "$MAPS"; echo "== cleaned up (programs detached)"; }
trap cleanup EXIT
sudo rm -rf "$PROG" "$MAPS"

echo "== Compile"
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I../probe -c trustguard_enforce.bpf.c -o trustguard_enforce.bpf.o || exit 1
echo "== Load + attach"
sudo bpftool prog loadall trustguard_enforce.bpf.o "$PROG" autoattach pinmaps "$MAPS" || exit 1
sudo bpftool prog show | grep -E "tg_exec|tg_connect|tg_file_open"

PID=$(docker inspect -f '{{.State.Pid}}' $C)
NS=$(sudo readlink /proc/$PID/ns/net | tr -dc '0-9')
HOSTNS=$(sudo readlink /proc/1/ns/net | tr -dc '0-9')
[ -n "$NS" ] && [ "$NS" != "$HOSTNS" ] || { echo "REFUSING: agent ns '$NS' is empty or the host's"; exit 1; }
KEY=$(python3 -c "import struct,sys;print(' '.join('%02x'%b for b in struct.pack('<Q',$NS)))")
settier() { sudo bpftool map update pinned "$MAPS/agent_tier" key hex $KEY value hex $(printf '%02x' $1) 00 00 00; }
nfiles() { sudo sh -c "ls /proc/$PID/root/tmp 2>/dev/null | grep -c '^tgw_'"; }
echo "agent_4 netns=$NS (host netns=$HOSTNS)"

echo "== Start a writer/connector loop inside $C (tier 0)"
docker exec -d $C python3 -c "
import time,socket
i=0
while True:
    try:
        open('/tmp/tgw_%d'%i,'w').close(); i+=1
    except Exception: pass
    try:
        s=socket.create_connection(('orchestrator',8080),timeout=1); s.close()
    except Exception: pass
    time.sleep(1)
"
sleep 7
A=$(nfiles); echo "A) tier MONITOR   for 7 s -> files created: $A  (expect >= 5)"

settier 2
sleep 2; B1=$(nfiles); sleep 7; B2=$(nfiles)
echo "B) tier QUARANTINE for 9 s -> files before/after: $B1 / $B2  (expect equal: writes denied)"
echo "   deny counters:"; sudo bpftool map dump pinned "$MAPS/deny_counts" | sed 's/^/     /'

echo "C) exec while quarantined (expect: operation not permitted)"
docker exec $C true 2>&1 | head -2 | sed 's/^/     /'
echo "D) inbound still works (expect HTTP 200 from agent_4 and agent_3):"
for p in 8084 8083; do printf "     port $p -> "; curl -s -o /dev/null -w '%{http_code}\n' --max-time 3 http://localhost:$p/health; done

settier 0
sleep 3; E1=$(nfiles); sleep 5; E2=$(nfiles)
echo "E) back to MONITOR for 8 s -> files before/after: $E1 / $E2  (expect growth)"
echo "== Done. Restarting $C to remove the test loop"
docker restart $C >/dev/null
