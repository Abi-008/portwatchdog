// SPDX-License-Identifier: (MIT OR GPL-2.0)
/*
 * PortWatchdog kernel side (ADR-0002, ADR-0004).
 *
 *  pwdog_xdp      XDP program on the lab NIC. For every frame:
 *                   1. bounds-checked parse: Ethernet (+1 VLAN tag) -> IPv4/IPv6
 *                   2. source in the blocklist and not expired?  -> XDP_DROP
 *                   3. IP fragment? -> report the piece (Phase 3, ADR-0014)
 *                   4. TCP? -> push a compact event to the ring buffer
 *                   5. DNS/HTTP to a watched port? -> its first bytes (Phase 4, ADR-0015)
 *                   6. UDP? -> one event per new (source, port), unless it
 *                      answers a datagram we sent (ADR-0024)
 *                 Everything else -> XDP_PASS. This program never decides to
 *                 block; it only enforces what userspace put in the blocklist.
 *
 *  pwdog_egress   TCX egress program on the same NIC (ADR-0024). Sees what
 *                 this host SENDS, which XDP (ingress only) never does:
 *                   - our own UDP datagrams: remembered in udp_out, so the
 *                     replies to them (DNS, NTP answers) are not probes
 *                   - ICMP / ICMPv6 port unreachable: our kernel telling a
 *                     prober "nothing listens on that UDP port". Reported
 *                     with the quoted datagram's addresses and ports.
 *                 It never drops or changes a packet (TCX_NEXT always).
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
#define PROTO_UDP    17
#define PROTO_ICMP   1
#define PROTO_ICMPV6 58
#define ICMP_DEST_UNREACH   3   /* ICMPv4 type */
#define ICMP_PORT_UNREACH   3   /* ICMPv4 code */
#define ICMPV6_DEST_UNREACH 1   /* ICMPv6 type */
#define ICMPV6_PORT_UNREACH 4   /* ICMPv6 code */
#define NH_HOP       0    /* IPv6 hop-by-hop options   */
#define NH_ROUTING   43   /* IPv6 routing header       */
#define NH_FRAGMENT  44   /* IPv6 fragment header      */
#define NH_AUTH      51   /* IPsec authentication hdr  */
#define NH_DSTOPTS   60   /* IPv6 destination options  */
#define AF_INET      2
#define AF_INET6     10
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT    2
#define TCP_SYN_RECV    3
#define TH_SYN          0x02  /* flag bits in byte 13 of the TCP header */
#define TH_ACK          0x10

char LICENSE[] SEC("license") = "Dual MIT/GPL";

/* Set by the loader before load: the inode of its network namespace.
 * Tracepoints fire for every socket on the machine, in every namespace
 * (containers included); only sockets in ours describe this sensor's host. */
const volatile __u32 target_netns = 0;

/* Set by the loader to 1 only once the egress program is attached. Without
 * egress there is no udp_out, so replies to our own DNS lookups would look
 * like a scan of our ephemeral ports: better to report no UDP at all
 * (fail quiet, said so in the loader's "ready" line) than to cry wolf. */
volatile __u32 udp_on = 0;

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

/* Ports whose payload userspace wants (Phase 4): index = port, value =
 * PWDOG_APP_* bits. Filled by the loader from its command line before
 * attach; everything else never leaves the kernel. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} app_ports SEC(".maps");

/* Data segments already reported per TCP flow. LRU: an attacker opening
 * many flows only recycles entries, never grows the map. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct pwdog_flowkey);
	__type(value, __u8);
} payload_flows SEC(".maps");

/* UDP we sent, by (local addr, local port, peer addr, peer port), value =
 * when (CLOCK_MONOTONIC ns). Written by pwdog_egress, read by XDP. LRU: a
 * host talking to many peers recycles entries, never grows the map. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct pwdog_flowkey);
	__type(value, __u64);
} udp_out SEC(".maps");

/* When each (source, destination, port) was last reported. LRU, as above:
 * a scan of 65535 ports from many sources only recycles entries. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct pwdog_flowkey);
	__type(value, __u64);
} udp_seen SEC(".maps");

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

/* Report one IP fragment. The kernel reassembles fragments only AFTER XDP, so
 * this is the one place that sees each piece as the attacker sent it: tiny
 * pieces and overlapping offsets (RFC 1858, RFC 3128) vanish once the stack
 * has rebuilt the datagram. Userspace does the reassembly bookkeeping. */
static __always_inline void report_fragment(struct xdp_md *ctx, struct pwdog_addr *src,
					    const __u8 *daddr, __u8 ttl, __u16 frag,
					    __u32 id, __u32 off, __u32 plen, __u8 proto,
					    void *payload)
{
	void *data_end = (void *)(long)ctx->data_end;
	struct pwdog_event *ev;

	bump(STAT_FRAGMENTS);
	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		bump(STAT_RB_FULL);
		return;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->ts_ns = bpf_ktime_get_ns();
	ev->kind = PWDOG_EV_FRAGMENT;
	ev->family = src->family;
	ev->ttl = ttl;
	ev->frag = frag;
	ev->ifindex = ctx->ingress_ifindex;
	ev->frag_id = id;
	ev->frag_off = off;
	ev->frag_len = plen;
	ev->l4_proto = proto;
	__builtin_memcpy(ev->saddr, src->addr, 16);
	__builtin_memcpy(ev->daddr, daddr, 16);

	/* Copy min(24, payload length, bytes actually in the frame). The
	 * payload length comes from the IP header, not the frame: Ethernet pads
	 * short frames to 60 bytes, and padding is not payload. A fixed-bound
	 * loop with a bounds check per byte is what the verifier can prove safe.
	 * No #pragma unroll: clang cannot fully unroll a loop with an early exit
	 * (it warned and emitted a loop anyway), and the verifier has accepted
	 * bounded loops since 5.3, like the payload copy below. */
	__u8 *p = payload;
	int i;
	for (i = 0; i < PWDOG_FRAG_DATA; i++) {
		if ((__u32)i >= plen || (void *)(p + i + 1) > data_end)
			break;
		ev->data[i] = p[i];
	}
	ev->data_len = i;
	bpf_ringbuf_submit(ev, 0);
}

static __always_inline int app_watched(__u16 port, __u8 bit)
{
	__u32 k = port;
	__u8 *v = bpf_map_lookup_elem(&app_ports, &k);
	return v && (*v & bit);
}

/* Report the first PWDOG_PAYLOAD_MAX bytes of an application payload.
 * `payload` points at the first byte after the transport header; `plen`
 * is the payload length per the IP header (frame padding excluded). */
static __always_inline void report_payload(struct xdp_md *ctx, struct pwdog_addr *src,
					   const __u8 *daddr, __u8 ttl, __u8 proto,
					   __u16 sport, __u16 dport, __u32 seq,
					   __u8 *payload, __u32 plen)
{
	void *data_end = (void *)(long)ctx->data_end;
	struct pwdog_payload *ev;
	__u32 i;

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		bump(STAT_RB_FULL);
		return;
	}
	ev->ts_ns = bpf_ktime_get_ns();
	ev->kind = PWDOG_EV_PAYLOAD;
	ev->family = src->family;
	ev->proto = proto;
	ev->ttl = ttl;
	ev->sport = sport;
	ev->dport = dport;
	ev->len = plen > 0xffff ? 0xffff : plen;
	ev->seq = seq;
	__builtin_memcpy(ev->saddr, src->addr, 16);
	__builtin_memcpy(ev->daddr, daddr, 16);
	/* Bounded loop, one bounds check per byte: provably inside the packet. */
	for (i = 0; i < PWDOG_PAYLOAD_MAX; i++) {
		if (i >= plen || (void *)(payload + i + 1) > data_end)
			break;
		ev->data[i] = payload[i];
	}
	ev->caplen = i;
	bpf_ringbuf_submit(ev, 0);
	bump(STAT_PAYLOADS);
}

/* Was the datagram (peer:pport -> local:lport) an answer to one we sent from
 * lport to peer:pport recently? Keys are written by pwdog_egress. */
static __always_inline int udp_is_reply(__u8 family, const __u8 *peer, __u16 pport,
					const __u8 *local, __u16 lport, __u64 now)
{
	struct pwdog_flowkey k = {};
	__u64 *t;

	k.family = family;
	k.sport = lport;
	k.dport = pport;
	__builtin_memcpy(k.saddr, local, 16);
	__builtin_memcpy(k.daddr, peer, 16);
	t = bpf_map_lookup_elem(&udp_out, &k);
	return t && now - *t < PWDOG_UDP_REPLY_NS;
}

/* Report one inbound UDP datagram, at most once a second per (source,
 * destination, port). The payload is not copied: the scan signal is WHICH
 * ports one source touches, and how much it sent (nmap's default probe to
 * a port it has no payload for is empty). */
static __always_inline void report_udp(struct xdp_md *ctx, struct pwdog_addr *src,
				       const __u8 *daddr, __u8 ttl, __u16 ip_id, __u16 ip_len,
				       __u16 frag, __u16 sport, __u16 dport, __u32 plen)
{
	struct pwdog_flowkey k = {};
	struct pwdog_event *ev;
	__u64 now = bpf_ktime_get_ns(), *t;

	if (udp_is_reply(src->family, src->addr, sport, daddr, dport, now)) {
		bump(STAT_UDP_REPLIES);
		return;
	}
	k.family = src->family;
	k.dport = dport;
	__builtin_memcpy(k.saddr, src->addr, 16);
	__builtin_memcpy(k.daddr, daddr, 16);
	t = bpf_map_lookup_elem(&udp_seen, &k);
	if (t && now - *t < PWDOG_UDP_REPORT_NS)
		return;
	if (t)
		*t = now;
	else
		bpf_map_update_elem(&udp_seen, &k, &now, BPF_ANY);

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		bump(STAT_RB_FULL);
		return;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->ts_ns = now;
	ev->kind = PWDOG_EV_UDP;
	ev->family = src->family;
	ev->ttl = ttl;
	ev->sport = sport;
	ev->dport = dport;
	ev->ip_id = ip_id;
	ev->window = plen > 0xffff ? 0xffff : plen;
	ev->frag = frag;
	ev->ip_len = ip_len;
	ev->ifindex = ctx->ingress_ifindex;
	ev->l4_proto = PROTO_UDP;
	__builtin_memcpy(ev->saddr, src->addr, 16);
	__builtin_memcpy(ev->daddr, daddr, 16);
	bpf_ringbuf_submit(ev, 0);
	bump(STAT_UDP_EVENTS);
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
	__u32 l4_len;      /* transport header + data, per the IP header */
	__u8 l4proto;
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
		ip_len = bpf_ntohs(ip->tot_len);
		if (ip_len < ihl) {   /* total length shorter than its own header */
			bump(STAT_MALFORMED);
			return XDP_PASS;
		}
		src.family = 4;
		__builtin_memcpy(src.addr, &ip->saddr, 4);
		if (is_blocked(&src)) {
			bump(STAT_BLOCK_DROPS);
			return XDP_DROP;
		}
		__builtin_memcpy(daddr, &ip->daddr, 4);
		ttl = ip->ttl;
		ip_id = bpf_ntohs(ip->id);
		__u16 fo = bpf_ntohs(ip->frag_off);
		if (fo & IP_MF)
			frag |= PWDOG_FRAG_MF;
		if (fo & IP_DF)
			frag |= PWDOG_FRAG_DF;
		if ((fo & IP_MF) || (fo & IP_OFFMASK)) {
			/* Any fragment, first or not: report the piece, never parse
			 * TCP out of it. A first fragment may hold only part of the
			 * TCP header (nmap -f sends 8 bytes), and reading 20 bytes
			 * there would take Ethernet padding as the flags. */
			report_fragment(ctx, &src, daddr, ttl, frag, ip_id,
					(fo & IP_OFFMASK) * 8, ip_len - ihl, ip->protocol,
					cursor + ihl);
			return XDP_PASS;
		}
		l4proto = ip->protocol;
		l4 = cursor + ihl;
		l4_len = ip_len - ihl;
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
		__builtin_memcpy(daddr, &ip6->daddr, 16);
		ttl = ip6->hop_limit;
		ip_len = bpf_ntohs(ip6->payload_len);

		/* Walk extension headers (RFC 8200 s4): each starts with
		 * (next header, length). A scanner can put TCP behind a chain of
		 * them to slip past parsers that only look at the fixed header.
		 * Bounded at 6, more than any legitimate packet carries; a longer
		 * chain is itself suspicious and is counted as malformed. */
		__u8 nh = ip6->nexthdr;
		void *p = ip6 + 1;
		__u32 ext = 0;
		int i;
		for (i = 0; i < 6; i++) {
			if (nh == PROTO_TCP || nh == PROTO_UDP)
				break;
			if (nh == NH_FRAGMENT) {
				struct frag_hdr *fh = p;
				if ((void *)(fh + 1) > data_end || ext + 8 > ip_len) {
					bump(STAT_MALFORMED);
					return XDP_PASS;
				}
				__u16 fo = bpf_ntohs(fh->frag_off);
				if (fo & 1)
					frag |= PWDOG_FRAG_MF;
				bump(STAT_IPV6_EXT);
				/* v6 fragment offset is in the top 13 bits, 8-byte units */
				report_fragment(ctx, &src, daddr, ttl, frag | PWDOG_FRAG_EXT,
						bpf_ntohl(fh->identification), (fo >> 3) * 8,
						ip_len - ext - 8, fh->nexthdr,
						(void *)(fh + 1));
				return XDP_PASS;
			}
			if (nh != NH_HOP && nh != NH_ROUTING && nh != NH_DSTOPTS && nh != NH_AUTH)
				break;   /* ESP, no-next-header, UDP, ICMPv6...: not TCP */
			struct ipv6_opt_hdr *oh = p;
			if ((void *)(oh + 1) > data_end) {
				bump(STAT_MALFORMED);
				return XDP_PASS;
			}
			/* AH counts 4-byte units minus 2; the rest 8-byte units minus 1 */
			__u32 len = nh == NH_AUTH ? ((__u32)oh->hdrlen + 2) * 4
						  : ((__u32)oh->hdrlen + 1) * 8;
			nh = oh->nexthdr;
			ext += len;
			if (ext > ip_len || ext > 2048) {
				bump(STAT_MALFORMED);
				return XDP_PASS;
			}
			p = (void *)(ip6 + 1) + ext;
		}
		if (ext)
			bump(STAT_IPV6_EXT);
		if (nh != PROTO_TCP && nh != PROTO_UDP) {
			if (i == 6)
				bump(STAT_MALFORMED);   /* chain longer than we walk */
			else
				bump(STAT_NON_TCP);
			return XDP_PASS;
		}
		if (ext)
			frag |= PWDOG_FRAG_EXT;
		l4proto = nh;
		l4 = p;
		l4_len = ip_len - ext;
	} else {
		return XDP_PASS;   /* ARP etc.: not ours */
	}

	if (l4proto == PROTO_UDP) {
		/* UDP: every new (source, port) for the scan detector (ADR-0024),
		 * plus the payload of watched ports (DNS, Phase 4). */
		struct udphdr *udp = l4;
		if ((void *)(udp + 1) > data_end || l4_len < sizeof(*udp)) {
			bump(STAT_MALFORMED);
			return XDP_PASS;
		}
		__u16 us = bpf_ntohs(udp->source);
		__u16 ud = bpf_ntohs(udp->dest);
		__u32 plen = l4_len - sizeof(*udp);
		if (udp_on)
			report_udp(ctx, &src, daddr, ttl, ip_id, ip_len, frag, us, ud, plen);
		if (app_watched(ud, PWDOG_APP_UDP) && plen > 0)
			report_payload(ctx, &src, daddr, ttl, PROTO_UDP, us, ud, 0,
				       (__u8 *)(udp + 1), plen);
		else
			bump(STAT_NON_TCP);
		return XDP_PASS;
	}
	if (l4proto != PROTO_TCP) {
		bump(STAT_NON_TCP);
		return XDP_PASS;
	}

	tcp = l4;
	if ((void *)(tcp + 1) > data_end) {
		bump(STAT_MALFORMED);
		return XDP_PASS;
	}
	/* The header must fit inside the IP payload, not merely inside the
	 * frame (which may be padded), and its data offset must be sane. */
	if (tcp->doff < 5 || l4_len < (__u32)tcp->doff * 4) {
		bump(STAT_MALFORMED);
		return XDP_PASS;
	}

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		/* Userspace is behind. Count the loss; never block the packet path. */
		bump(STAT_RB_FULL);
		return XDP_PASS;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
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

	/* Phase 4: the first data segments of flows to watched ports (HTTP,
	 * DNS over TCP). Counted per flow in an LRU map, so a long download
	 * costs two events, not thousands. */
	__u32 hlen = (__u32)tcp->doff * 4;
	__u16 tdport = bpf_ntohs(tcp->dest);
	if (app_watched(tdport, PWDOG_APP_TCP)) {
		struct pwdog_flowkey fk = {};
		__u8 one = 1, *seen;
		fk.family = src.family;
		fk.sport = tcp->source;
		fk.dport = tcp->dest;
		__builtin_memcpy(fk.saddr, src.addr, 16);
		__builtin_memcpy(fk.daddr, daddr, 16);
		/* A SYN without ACK opens a NEW connection on this 4-tuple: forget
		 * the old connection's count. Without this, a client that reuses a
		 * source port (ephemeral-port wrap after ~28k connections, or on
		 * purpose: curl --local-port) had every later request on it hidden
		 * from the app-layer detectors (Phase 11 lab finding). A forged SYN
		 * can only make us report two more segments of that flow. */
		if ((((__u8 *)tcp)[13] & (TH_SYN | TH_ACK)) == TH_SYN)
			bpf_map_delete_elem(&payload_flows, &fk);
		if (l4_len <= hlen)
			return XDP_PASS;
		seen = bpf_map_lookup_elem(&payload_flows, &fk);
		if (seen && *seen >= PWDOG_PAYLOAD_SEGS)
			return XDP_PASS;
		if (seen)
			*seen += 1;
		else
			bpf_map_update_elem(&payload_flows, &fk, &one, BPF_ANY);
		if (hlen > 60)
			return XDP_PASS;
		report_payload(ctx, &src, daddr, ttl, PROTO_TCP, bpf_ntohs(tcp->source),
			       tdport, bpf_ntohl(tcp->seq), (__u8 *)tcp + hlen, l4_len - hlen);
	}
	return XDP_PASS;
}

/* ------------------------------------------------------------------ egress */

/* Remember that we sent a UDP datagram local:lport -> peer:pport. Refreshed
 * at most once a second per conversation: a QUIC upload is thousands of
 * datagrams a second, and one write a second keeps the entry fresh. */
static __always_inline void note_udp_out(__u8 family, const __u8 *local, const __u8 *peer,
					 struct udphdr *udp)
{
	struct pwdog_flowkey k = {};
	__u64 now = bpf_ktime_get_ns(), *t;

	k.family = family;
	k.sport = bpf_ntohs(udp->source);
	k.dport = bpf_ntohs(udp->dest);
	__builtin_memcpy(k.saddr, local, 16);
	__builtin_memcpy(k.daddr, peer, 16);
	t = bpf_map_lookup_elem(&udp_out, &k);
	if (t) {
		if (now - *t >= PWDOG_UDP_REPORT_NS)
			*t = now;
	} else {
		bpf_map_update_elem(&udp_out, &k, &now, BPF_ANY);
	}
	bump(STAT_EGRESS_UDP);
}

/* Our kernel just told `prober` that nothing listens on UDP port `dport`.
 * prober/pport/us/dport are the QUOTED datagram's fields (RFC 792: an ICMP
 * error carries the offending IP header + its first 8 bytes, which for UDP
 * is the whole UDP header). The quote is our own kernel's copy of a packet
 * it really received, so it is trustworthy as a record of "this port was
 * probed and is closed" - but its source address is still whatever the
 * prober wrote, so it proves nothing about who they are (ADR-0001). */
static __always_inline void report_unreach(struct __sk_buff *skb, __u8 family,
					   const __u8 *prober, const __u8 *us,
					   struct udphdr *qudp)
{
	struct pwdog_event *ev;
	__u64 now = bpf_ktime_get_ns();
	__u16 pport = bpf_ntohs(qudp->source), dport = bpf_ntohs(qudp->dest);

	/* A late answer to a lookup we already gave up on (socket closed): the
	 * unreachable goes to a server we talk to, not to a prober. */
	if (udp_is_reply(family, prober, pport, us, dport, now)) {
		bump(STAT_UDP_REPLIES);
		return;
	}
	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		bump(STAT_RB_FULL);
		return;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->ts_ns = now;
	ev->kind = PWDOG_EV_UNREACH;
	ev->family = family;
	ev->sport = pport;
	ev->dport = dport;
	ev->ifindex = skb->ifindex;
	ev->l4_proto = PROTO_UDP;
	__builtin_memcpy(ev->saddr, prober, 16);
	__builtin_memcpy(ev->daddr, us, 16);
	bpf_ringbuf_submit(ev, 0);
	bump(STAT_UNREACH);
}

/* TCX (link-based TC, kernel 6.6+) on egress. Only reads; always TCX_NEXT,
 * so the packet goes on unchanged and any other TC program still runs.
 * Locally built UDP and ICMP error packets keep their headers in the linear
 * part of the skb, which is what direct packet access covers; anything that
 * does not is simply skipped (fail open: never drop, never pull). */
SEC("tcx/egress")
int pwdog_egress(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	__u8 local[16] = {}, peer[16] = {};
	__u16 proto;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TCX_NEXT;
	proto = eth->h_proto;
	void *cursor = eth + 1;
	if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
		struct vlan_hdr *vh = cursor;
		if ((void *)(vh + 1) > data_end)
			return TCX_NEXT;
		proto = vh->h_vlan_encapsulated_proto;
		cursor = vh + 1;
	}

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = cursor;
		if ((void *)(ip + 1) > data_end)
			return TCX_NEXT;
		__u32 ihl = ip->ihl * 4;
		if (ihl < sizeof(*ip) || cursor + ihl > data_end)
			return TCX_NEXT;
		if (bpf_ntohs(ip->frag_off) & (IP_MF | IP_OFFMASK))
			return TCX_NEXT;   /* a later fragment has no UDP/ICMP header */
		void *l4 = cursor + ihl;
		if (ip->protocol == PROTO_UDP) {
			struct udphdr *udp = l4;
			if ((void *)(udp + 1) > data_end)
				return TCX_NEXT;
			__builtin_memcpy(local, &ip->saddr, 4);
			__builtin_memcpy(peer, &ip->daddr, 4);
			note_udp_out(4, local, peer, udp);
		} else if (ip->protocol == PROTO_ICMP) {
			struct icmphdr *ic = l4;
			if ((void *)(ic + 1) > data_end)
				return TCX_NEXT;
			if (ic->type != ICMP_DEST_UNREACH || ic->code != ICMP_PORT_UNREACH)
				return TCX_NEXT;
			/* The quoted IP header: validate it like any other header. */
			struct iphdr *q = (void *)(ic + 1);
			if ((void *)(q + 1) > data_end)
				return TCX_NEXT;
			__u32 qihl = q->ihl * 4;
			if (qihl < sizeof(*q) || q->protocol != PROTO_UDP)
				return TCX_NEXT;
			struct udphdr *qudp = (void *)q + qihl;
			if ((void *)(qudp + 1) > data_end)
				return TCX_NEXT;
			__builtin_memcpy(peer, &q->saddr, 4);
			__builtin_memcpy(local, &q->daddr, 4);
			report_unreach(skb, 4, peer, local, qudp);
		}
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = cursor;
		if ((void *)(ip6 + 1) > data_end)
			return TCX_NEXT;
		/* Our own packets: no extension-header walk. The stack adds none
		 * to plain UDP or ICMPv6 errors. */
		if (ip6->nexthdr == PROTO_UDP) {
			struct udphdr *udp = (void *)(ip6 + 1);
			if ((void *)(udp + 1) > data_end)
				return TCX_NEXT;
			__builtin_memcpy(local, &ip6->saddr, 16);
			__builtin_memcpy(peer, &ip6->daddr, 16);
			note_udp_out(6, local, peer, udp);
		} else if (ip6->nexthdr == PROTO_ICMPV6) {
			struct icmp6hdr *ic = (void *)(ip6 + 1);
			if ((void *)(ic + 1) > data_end)
				return TCX_NEXT;
			if (ic->icmp6_type != ICMPV6_DEST_UNREACH ||
			    ic->icmp6_code != ICMPV6_PORT_UNREACH)
				return TCX_NEXT;
			struct ipv6hdr *q = (void *)(ic + 1);
			if ((void *)(q + 1) > data_end || q->nexthdr != PROTO_UDP)
				return TCX_NEXT;
			struct udphdr *qudp = (void *)(q + 1);
			if ((void *)(qudp + 1) > data_end)
				return TCX_NEXT;
			__builtin_memcpy(peer, &q->saddr, 16);
			__builtin_memcpy(local, &q->daddr, 16);
			report_unreach(skb, 6, peer, local, qudp);
		}
	}
	return TCX_NEXT;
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

	(void)ctx; /* BPF_PROG passes the raw context too; we use the typed args */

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
