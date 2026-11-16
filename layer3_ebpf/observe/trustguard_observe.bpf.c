// TrustGuard Layer 3 - observation probe v2 (libbpf CO-RE). OBSERVE ONLY:
// nothing here can deny or alter an operation. It only counts, and only for
// tasks/sockets whose network-namespace ID is present in the `watch` map
// (written by user space = the agent containers). Everything else returns at
// once, so the host and other containers are not measured.
//
//   syscalls  raw_tp/sys_enter                  -> sys_counts  (ns, syscall id)
//   network   kprobe/tcp_sendmsg  (bytes sent)  -> net_bytes   (ns, peer IP, dir)
//             kprobe/tcp_cleanup_rbuf (bytes read by the application)
//   files     raw_tp/sys_enter (open/openat/openat2) -> file_prefix (ns, path prefix)
//
// Counters are cumulative; user space takes differences per window.
//
// Thesis: MACS999 - Syed Mohammad Osaid Gilani - 7892883
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define PREFIX_LEN 48

struct tg_sys_key  { __u64 ns; __u32 id;   __u32 pad; };
struct tg_net_key  { __u64 ns; __u32 peer; __u32 dir; };   // dir 0 = sent, 1 = received
struct tg_file_key { __u64 ns; char prefix[PREFIX_LEN]; };

struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 64);
         __type(key, __u64); __type(value, __u8); } watch SEC(".maps");

struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192);
         __type(key, struct tg_sys_key); __type(value, __u64); } sys_counts SEC(".maps");

struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024);
         __type(key, struct tg_net_key); __type(value, __u64); } net_bytes SEC(".maps");

struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, struct tg_file_key); __type(value, __u64); } file_prefix SEC(".maps");

static __always_inline int watched(__u64 ns)
{
    return ns && bpf_map_lookup_elem(&watch, &ns) != 0;
}

static __always_inline __u64 task_ns(void)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    return (__u64)BPF_CORE_READ(t, nsproxy, net_ns, ns.inum);
}

#define ADD_TO(map, keyp, amount)                                           \
    do {                                                                    \
        __u64 *_v = bpf_map_lookup_elem(map, keyp);                         \
        if (_v) {                                                           \
            __sync_fetch_and_add(_v, amount);                               \
        } else {                                                            \
            __u64 _n = (amount);                                            \
            if (bpf_map_update_elem(map, keyp, &_n, BPF_NOEXIST)) {         \
                _v = bpf_map_lookup_elem(map, keyp);                        \
                if (_v) __sync_fetch_and_add(_v, amount);                   \
            }                                                               \
        }                                                                   \
    } while (0)

// File-open accounting. prefix = the path up to (not including) its 3rd '/', i.e.
// two levels: /usr/lib/python3.11/x.py -> /usr/lib ; /proc/self/stat -> /proc/self
static __always_inline void count_open(__u64 ns, const char *fn)
{
    char tmp[64] = {};
    if (bpf_probe_read_user_str(tmp, sizeof(tmp), fn) <= 0)
        return;
    struct tg_file_key k = {};
    k.ns = ns;
    int slashes = 0;
    for (int i = 0; i < PREFIX_LEN - 1; i++) {
        char c = tmp[i];
        if (c == 0)
            break;
        if (c == '/' && ++slashes == 3)
            break;
        k.prefix[i] = c;
    }
    ADD_TO(&file_prefix, &k, 1);
}

SEC("raw_tp/sys_enter")
int tg_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    __u64 ns = task_ns();
    if (!watched(ns))
        return 0;
    __u32 id = (__u32)ctx->args[1];
    struct tg_sys_key k = {};
    k.ns = ns;
    k.id = id;
    ADD_TO(&sys_counts, &k, 1);

    // x86_64: open(2) filename = arg1 (di); openat(257) / openat2(437) = arg2 (si)
    if (id == 2 || id == 257 || id == 437) {
        struct pt_regs *regs = (struct pt_regs *)ctx->args[0];
        const char *fn = (const char *)(id == 2 ? BPF_CORE_READ(regs, di)
                                                : BPF_CORE_READ(regs, si));
        count_open(ns, fn);
    }
    return 0;
}

static __always_inline void account(struct sock *sk, __u32 dir, __u64 bytes)
{
    __u64 ns = (__u64)BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
    if (!watched(ns))
        return;
    struct tg_net_key k = {};
    k.ns = ns;
    k.peer = BPF_CORE_READ(sk, __sk_common.skc_daddr);   // network byte order
    k.dir = dir;
    ADD_TO(&net_bytes, &k, bytes);
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(tg_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    if (size)
        account(sk, 0, size);
    return 0;
}

SEC("kprobe/tcp_cleanup_rbuf")
int BPF_KPROBE(tg_tcp_cleanup_rbuf, struct sock *sk, int copied)
{
    if (copied > 0)
        account(sk, 1, (__u64)copied);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
