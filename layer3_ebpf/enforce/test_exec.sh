#!/bin/bash
# Part 1.4b: prove the exec hook. A process already inside agent_4 tries to
# run /bin/true every second; exec denials must appear only in QUARANTINE.
set -u
cd "$(dirname "$0")"
PROG=/sys/fs/bpf/tgenf; MAPS=/sys/fs/bpf/tgenf_maps; C=trustguard_agent4
cleanup() { sudo rm -rf "$PROG" "$MAPS"; echo "== cleaned up (programs detached)"; }
trap cleanup EXIT
sudo rm -rf "$PROG" "$MAPS"
sudo bpftool prog loadall trustguard_enforce.bpf.o "$PROG" autoattach pinmaps "$MAPS" || exit 1
PID=$(docker inspect -f '{{.State.Pid}}' $C)
NS=$(sudo readlink /proc/$PID/ns/net | tr -dc '0-9')
HOSTNS=$(sudo readlink /proc/1/ns/net | tr -dc '0-9')
[ -n "$NS" ] && [ "$NS" != "$HOSTNS" ] || { echo "REFUSING: bad ns"; exit 1; }
KEY=$(python3 -c "import struct;print(' '.join('%02x'%b for b in struct.pack('<Q',$NS)))")
settier() { sudo bpftool map update pinned "$MAPS/agent_tier" key hex $KEY value hex $(printf '%02x' $1) 00 00 00; }
execs() { sudo bpftool -j map dump pinned "$MAPS/deny_counts" | python3 -c "
import sys,json
def find(o):
    if isinstance(o,dict):
        if 'exec' in o and not isinstance(o['exec'],(dict,list)): return o['exec']
        for v in o.values():
            r=find(v)
            if r is not None: return r
    elif isinstance(o,list):
        for v in o:
            r=find(v)
            if r is not None: return r
    return None
r=find(json.load(sys.stdin))
print(0 if r is None else r)"; }
settier 0
docker exec -d $C python3 -c "
import subprocess,time
while True:
    try: subprocess.run(['/bin/true'])
    except Exception: pass
    time.sleep(1)
"
sleep 6;  echo "MONITOR    6 s -> exec denials: $(execs)   (expect 0)"
settier 2; sleep 8
echo "QUARANTINE 8 s -> exec denials: $(execs)   (expect >= 5)"
settier 0; docker restart $C >/dev/null
