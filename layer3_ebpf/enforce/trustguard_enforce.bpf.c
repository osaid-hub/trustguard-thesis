// TrustGuard Layer 3 - enforcement program (libbpf CO-RE, BPF LSM)
//
// Only agents whose network-namespace ID is present in agent_tier are ever
// touched; every other task (host, other containers, TrustGuard itself) is
// allowed. Any lookup failure also allows (fail-open), so a bug here can
// never lock up the host.
//
// Tier semantics (value in agent_tier):
//   0 MONITOR     nothing is denied
//   1 THROTTLE    token-bucket rate limit (per agent, per hook) on the same
//                 three sensitive operations. Within budget -> allowed; over
//                 budget -> denied with EPERM until tokens refill. Rate and
//                 burst come from throttle_cfg (set by user space); if rate is
//                 0 or the config is missing, THROTTLE does not limit.
//   2 QUARANTINE  deny: new program execution, outbound IPv4/IPv6 connect,
//                 and opening any file for writing. Reads still work, so the
//                 container is contained but not crashed, and it can still
//                 answer TrustGuard's telemetry polls (inbound traffic).
//
// Thesis: MACS999 - Syed Mohammad Osaid Gilani - 7892883
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM        1
#define AF_INET      2
#define AF_INET6     10
#ifndef FMODE_WRITE
#define FMODE_WRITE  0x2
#endif

#define TIER_MONITOR     0
#define TIER_THROTTLE    1
#define TIER_QUARANTINE  2

#define HOOK_EXEC     1
#define HOOK_CONNECT  2
#define HOOK_WRITE    3

struct tg_deny_event {
    __u64 ts_ns;
    __u64 net_ns_id;
    __u32 pid;
    __u32 hook;
    __u32 tier;
    char  comm[16];
};

struct tg_deny_stats {
    __u64 exec;
    __u64 connect;
    __u64 write;
};

struct tg_throttle_cfg {
    __u64 rate;     // tokens (operations) refilled per second
    __u64 burst;    // bucket capacity in operations
};

struct tg_bucket_key {
    __u64 ns;
    __u64 hook;
};

struct tg_bucket {
    __u64 milli_tokens;   // 1000 = one operation
    __u64 last_ns;
};

// ns id -> tier. Written by user space (TrustGuard policy translator).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, __u32);
} agent_tier SEC(".maps");

// ns id -> number of denials per hook (cheap, readable with bpftool)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, struct tg_deny_stats);
} deny_counts SEC(".maps");

// Global THROTTLE parameters (index 0)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tg_throttle_cfg);
} throttle_cfg_map SEC(".maps");

// Token buckets, one per (agent namespace, hook)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct tg_bucket_key);
    __type(value, struct tg_bucket);
} buckets SEC(".maps");

// One record per DENIAL (low volume) -> audit log in user space
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} deny_events SEC(".maps");

static __always_inline __u64 net_ns_id(void)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    return (__u64)BPF_CORE_READ(t, nsproxy, net_ns, ns.inum);
}

// Returns the tier of the current task's agent, or 0 if it is not an agent.
static __always_inline __u32 current_tier(__u64 *ns_out)
{
    __u64 ns = net_ns_id();
    *ns_out = ns;
    if (!ns)
        return TIER_MONITOR;
    __u32 *t = bpf_map_lookup_elem(&agent_tier, &ns);
    return t ? *t : TIER_MONITOR;
}

static __always_inline void record_denial(__u64 ns, __u32 hook, __u32 tier)
{
    struct tg_deny_stats zero = {};
    struct tg_deny_stats *s = bpf_map_lookup_elem(&deny_counts, &ns);
    if (!s) {
        bpf_map_update_elem(&deny_counts, &ns, &zero, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&deny_counts, &ns);
    }
    if (s) {
        if (hook == HOOK_EXEC)
            __sync_fetch_and_add(&s->exec, 1);
        else if (hook == HOOK_CONNECT)
            __sync_fetch_and_add(&s->connect, 1);
        else
            __sync_fetch_and_add(&s->write, 1);
    }

    struct tg_deny_event *e = bpf_ringbuf_reserve(&deny_events, sizeof(*e), 0);
    if (!e)
        return;          // buffer full: counters above still recorded it
    e->ts_ns     = bpf_ktime_get_ns();
    e->net_ns_id = ns;
    e->pid       = bpf_get_current_pid_tgid() >> 32;
    e->hook      = hook;
    e->tier      = tier;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

// Token bucket. Returns 1 if the operation fits in the budget.
// Not locked: concurrent CPUs can race on the same bucket, so the limit is
// approximate under heavy parallelism (documented limitation).
static __always_inline int throttle_allow(__u64 ns, __u32 hook)
{
    __u32 zero = 0;
    struct tg_throttle_cfg *cfg = bpf_map_lookup_elem(&throttle_cfg_map, &zero);
    if (!cfg || cfg->rate == 0)
        return 1;

    struct tg_bucket_key key = {};
    key.ns   = ns;
    key.hook = hook;
    __u64 now = bpf_ktime_get_ns();
    __u64 cap = cfg->burst * 1000;

    struct tg_bucket *b = bpf_map_lookup_elem(&buckets, &key);
    if (!b) {
        struct tg_bucket nb = {};
        nb.milli_tokens = cap > 1000 ? cap - 1000 : 0;   // this op uses one
        nb.last_ns = now;
        bpf_map_update_elem(&buckets, &key, &nb, BPF_NOEXIST);
        return 1;
    }

    __u64 elapsed = now - b->last_ns;
    __u64 tokens = b->milli_tokens + elapsed * cfg->rate / 1000000;
    if (tokens > cap)
        tokens = cap;
    b->last_ns = now;
    if (tokens >= 1000) {
        b->milli_tokens = tokens - 1000;
        return 1;
    }
    b->milli_tokens = tokens;
    return 0;
}

// Common decision: 0 = allow, -EPERM = deny (and record it).
static __always_inline int decide(__u64 ns, __u32 tier, __u32 hook)
{
    if (tier == TIER_QUARANTINE) {
        record_denial(ns, hook, tier);
        return -EPERM;
    }
    if (tier == TIER_THROTTLE && !throttle_allow(ns, hook)) {
        record_denial(ns, hook, tier);
        return -EPERM;
    }
    return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(tg_exec, struct linux_binprm *bprm)
{
    __u64 ns;
    __u32 tier = current_tier(&ns);
    return decide(ns, tier, HOOK_EXEC);
}

SEC("lsm/socket_connect")
int BPF_PROG(tg_connect, struct socket *sock, struct sockaddr *address,
             int addrlen)
{
    __u64 ns;
    __u32 tier = current_tier(&ns);
    if (tier == TIER_MONITOR)
        return 0;
    __u16 fam = BPF_CORE_READ(address, sa_family);
    if (fam != AF_INET && fam != AF_INET6)
        return 0;        // local (unix) sockets stay usable
    return decide(ns, tier, HOOK_CONNECT);
}

SEC("lsm/file_open")
int BPF_PROG(tg_file_open, struct file *file)
{
    __u64 ns;
    __u32 tier = current_tier(&ns);
    if (tier == TIER_MONITOR)
        return 0;
    if (!(BPF_CORE_READ(file, f_mode) & FMODE_WRITE))
        return 0;        // read-only opens are allowed
    return decide(ns, tier, HOOK_WRITE);
}

char LICENSE[] SEC("license") = "GPL";
