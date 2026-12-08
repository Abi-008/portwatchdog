// SPDX-License-Identifier: (MIT OR GPL-2.0)
/*
 * PortWatchdog kernel side (ADR-0002, ADR-0004).
 *
 *  pwdog_xdp      XDP program on the lab NIC. For every frame:
 *                   1. bounds-checked parse: Ethernet (+1 VLAN tag) -> IPv4/IPv6
 *                   2. source in the blocklist and not expired?  -> XDP_DROP
 *                   3. TCP? -> push a compact event to the ring buffer
 *                 Everything else -> XDP_PASS. This program never decides to
 *                 block; it only enforces what userspace put in the blocklist.
 *
 *  pwdog_verify   BTF tracepoint inet_sock_set_state. Reports a TCP socket
 *                 moving SYN_RECV -> ESTABLISHED: the kernel itself checked
 *                 that the peer echoed our ISN, so the peer's address is real
 *                 (ADR-0001, ADR-0009). Also SYN_SENT -> ESTABLISHED: we
 *                 opened that connection, so XDP (ingress only) must not
 *                 mistake its replies for probes (ADR-0012).
 *
 * The verifier rejects any packet access it can't prove is inside
 * [data, data_end), so every header read below is preceded by a bounds check.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "pwdog.h"

/* vmlinux.h carries types, not #defines, so the constants we need are here. */
#define ETH_P_IP     0x0800
#define ETH_P_IPV6   0x86DD
#define ETH_P_8021Q  0x8100
#define ETH_P_8021AD 0x88A8
#define IP_MF        0x2000
#define IP_DF        0x4000
#define IP_OFFMASK   0x1FFF
#define PROTO_TCP    6
#define AF_INET      2
#define AF_INET6     10
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT    2
#define TCP_SYN_RECV    3

char LICENSE[] SEC("license") = "Dual MIT/GPL";

/* Set by the loader before load: the inode of its network namespace.
 * Tracepoints fire for every socket on the machine, in every namespace
 * (containers included); only sockets in ours describe this sensor's host. */
const volatile __u32 target_netns = 0;

/* Kernel -> userspace events. 4 MiB: a burst of ~60k events before loss. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 << 20);
} events SEC(".maps");

/* Userspace -> kernel decisions. Written only by the loader (ADR-0011). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct pwdog_addr);
	__type(value, struct pwdog_block);
} blocklist SEC(".maps");

/* Counters, one slot per CPU so increments never contend. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT__MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);
	if (v)
		*v += 1;
}

/* Returns 1 if the source is blocked and the block has not expired. */
static __always_inline int is_blocked(struct pwdog_addr *src)
{
	struct pwdog_block *b = bpf_map_lookup_elem(&blocklist, src);
	if (!b)
		return 0;
	if (bpf_ktime_get_ns() >= b->expires_ns)
		return 0;   /* expired: fail open; the loader deletes it shortly */
	__sync_fetch_and_add(&b->drops, 1);
	return 1;
}

SEC("xdp")
int pwdog_xdp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct pwdog_addr src = {};
	struct pwdog_event *ev;
	struct tcphdr *tcp;
	__u8 daddr[16] = {};
	__u16 frag = 0, ip_id = 0, ip_len = 0;
	__u8 ttl;
	__u16 proto;
	void *l4;

	bump(STAT_PACKETS);

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		bump(STAT_MALFORMED);
		return XDP_PASS;
	}
	proto = eth->h_proto;
	void *cursor = eth + 1;

	/* One VLAN tag (802.1Q / 802.1ad). Deeper stacking is passed unparsed. */
	if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
		struct vlan_hdr *vh = cursor;
		if ((void *)(vh + 1) > data_end) {
			bump(STAT_MALFORMED);
			return XDP_PASS;
		}
		proto = vh->h_vlan_encapsulated_proto;
		cursor = vh + 1;
	}

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = cursor;
		if ((void *)(ip + 1) > data_end) {
			bump(STAT_MALFORMED);
			return XDP_PASS;
		}
		/* IHL counts 32-bit words; < 5 is impossible, and a lying IHL
		 * must not move our TCP pointer outside the packet. */
		__u32 ihl = ip->ihl * 4;
		if (ihl < sizeof(*ip) || cursor + ihl > data_end) {
			bump(STAT_MALFORMED);
			return XDP_PASS;
		}
		src.family = 4;
		__builtin_memcpy(src.addr, &ip->saddr, 4);
		if (is_blocked(&src)) {
			bump(STAT_BLOCK_DROPS);
			return XDP_DROP;
		}
		__u16 fo = bpf_ntohs(ip->frag_off);
		if (fo & IP_MF)
			frag |= PWDOG_FRAG_MF;
		if (fo & IP_DF)
			frag |= PWDOG_FRAG_DF;
		if (fo & IP_OFFMASK) {
			/* Non-first fragment: no TCP header here. Reassembly
			 * and evasion checks are Phase 3. */
			bump(STAT_FRAGMENTS);
			return XDP_PASS;
		}
		if (ip->protocol != PROTO_TCP) {
			bump(STAT_NON_TCP);
			return XDP_PASS;
		}
		__builtin_memcpy(daddr, &ip->daddr, 4);
		ttl = ip->ttl;
		ip_id = bpf_ntohs(ip->id);
		ip_len = bpf_ntohs(ip->tot_len);
		l4 = cursor + ihl;
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = cursor;
		if ((void *)(ip6 + 1) > data_end) {
			bump(STAT_MALFORMED);
			return XDP_PASS;
		}
		src.family = 6;
		__builtin_memcpy(src.addr, &ip6->saddr, 16);
		if (is_blocked(&src)) {
			bump(STAT_BLOCK_DROPS);
			return XDP_DROP;
		}
		/* Extension headers are not walked yet (Phase 3): TCP behind
		 * one is passed and counted as non-TCP. Known limitation. */
		if (ip6->nexthdr != PROTO_TCP) {
			bump(STAT_NON_TCP);
			return XDP_PASS;
		}
		__builtin_memcpy(daddr, &ip6->daddr, 16);
		ttl = ip6->hop_limit;
		ip_len = bpf_ntohs(ip6->payload_len);
		l4 = ip6 + 1;
	} else {
		return XDP_PASS;   /* ARP etc.: not ours */
	}

	tcp = l4;
	if ((void *)(tcp + 1) > data_end) {
		bump(STAT_MALFORMED);
		return XDP_PASS;
	}
	if (tcp->doff < 5) {   /* data offset below the minimum header */
		bump(STAT_MALFORMED);
		return XDP_PASS;
	}

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		/* Userspace is behind. Count the loss; never block the packet path. */
		bump(STAT_RB_FULL);
		return XDP_PASS;
	}
	ev->ts_ns = bpf_ktime_get_ns();
	ev->kind = PWDOG_EV_PACKET;
	ev->family = src.family;
	/* Byte 13 of the TCP header holds the 8 flag bits. */
	ev->tcp_flags = ((__u8 *)tcp)[13];
	ev->ttl = ttl;
	ev->sport = bpf_ntohs(tcp->source);
	ev->dport = bpf_ntohs(tcp->dest);
	ev->ip_id = ip_id;
	ev->window = bpf_ntohs(tcp->window);
	ev->frag = frag;
	ev->ip_len = ip_len;
	ev->ifindex = ctx->ingress_ifindex;
	__builtin_memcpy(ev->saddr, src.addr, 16);
	__builtin_memcpy(ev->daddr, daddr, 16);
	bpf_ringbuf_submit(ev, 0);
	bump(STAT_TCP_EVENTS);
	return XDP_PASS;
}

/* tp_btf: a BTF-typed tracepoint. The kernel hands us the real struct sock
 * pointer, so no tracefs mount is needed and field offsets are relocated to
 * the running kernel at load time (CO-RE). */
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(pwdog_verify, const struct sock *sk, const int oldstate, const int newstate)
{
	struct pwdog_event *ev;
	__u16 family;
	__u8 kind;

	if (newstate != TCP_ESTABLISHED)
		return 0;
	if (oldstate == TCP_SYN_RECV)
		kind = PWDOG_EV_VERIFIED;  /* they connected to us: their address is proven */
	else if (oldstate == TCP_SYN_SENT)
		kind = PWDOG_EV_LOCAL;     /* we connected out: replies are not probes */
	else
		return 0;
	if (BPF_CORE_READ(sk, sk_protocol) != PROTO_TCP)
		return 0;
	if (BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum) != target_netns)
		return 0;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		bump(STAT_RB_FULL);
		return 0;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->ts_ns = bpf_ktime_get_ns();
	ev->kind = kind;
	/* skc_daddr/skc_dport is the peer, skc_rcv_saddr/skc_num is us. Report the peer as the source,
	 * matching how packets are reported. skc_num is host order, skc_dport
	 * network order. */
	ev->sport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	ev->dport = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (family == AF_INET) {
		__u32 peer = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__u32 local = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		ev->family = 4;
		__builtin_memcpy(ev->saddr, &peer, 4);
		__builtin_memcpy(ev->daddr, &local, 4);
	} else {
		ev->family = 6;
		BPF_CORE_READ_INTO(ev->saddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(ev->daddr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
	}
	bpf_ringbuf_submit(ev, 0);
	bump(kind == PWDOG_EV_VERIFIED ? STAT_VERIFIED : STAT_LOCAL);
	return 0;
}
