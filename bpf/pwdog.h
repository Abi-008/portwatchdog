/* SPDX-License-Identifier: (MIT OR GPL-2.0) */
/* Types shared by the kernel programs (pwdog.bpf.c) and the loader (pwdog_loader.c).
 * Only fixed-width __uN types, so both sides agree on the layout byte for byte. */
#ifndef PWDOG_H
#define PWDOG_H

#define PWDOG_EV_PACKET   1  /* one TCP segment seen by XDP              */
#define PWDOG_EV_VERIFIED 2  /* kernel TCP: SYN_RECV -> ESTABLISHED (ADR-0009) */
#define PWDOG_EV_LOCAL    3  /* kernel TCP: SYN_SENT -> ESTABLISHED (we connected out) */
#define PWDOG_EV_FRAGMENT 4  /* one IP fragment (v4, or v6 Fragment header), Phase 3 */
#define PWDOG_EV_PAYLOAD  5  /* first bytes of a DNS/HTTP payload, Phase 4  */
#define PWDOG_EV_UDP      6  /* a UDP datagram to a new (source, port), ADR-0024 */
#define PWDOG_EV_UNREACH  7  /* we sent ICMP port unreachable (TC egress), ADR-0024 */

/* UDP ingress (ADR-0024). One event per (source, destination, port) per
 * second at most: a scan touches each port once or twice, a busy stream
 * (QUIC, RTP) to one port costs one event a second, not one per datagram. */
#define PWDOG_UDP_REPORT_NS  1000000000ull
/* A datagram from peer P:p to our port L is a REPLY, not a probe, when we
 * sent from L to P:p within this long (UDP has no handshake; this is the
 * same idea as conntrack's UDP timeout, 120-180 s). */
#define PWDOG_UDP_REPLY_NS   180000000000ull

/* app_ports map value bits: which transport a watched port is watched on. */
#define PWDOG_APP_TCP 0x1
#define PWDOG_APP_UDP 0x2

/* Application payload copied to userspace per event. 512 bytes holds a DNS
 * query (names are <= 255 bytes) and an HTTP request line plus the usual
 * headers. Longer requests are cut: the detector works on a prefix. */
#define PWDOG_PAYLOAD_MAX 512
/* Data segments reported per TCP flow: requests live at the start. */
#define PWDOG_PAYLOAD_SEGS 2

#define PWDOG_FRAG_MF   0x1  /* more-fragments bit set                    */
#define PWDOG_FRAG_DF   0x2  /* don't-fragment bit set                    */
#define PWDOG_FRAG_EXT  0x4  /* IPv6: TCP found behind extension headers  */

/* Bytes of each fragment's payload copied to userspace. 24 covers a TCP
 * header's ports, sequence, offset and flags (bytes 0..13) even when an
 * attacker splits it into 8-byte fragments (nmap -f), so userspace can
 * rebuild the probe the fragments hide. */
#define PWDOG_FRAG_DATA 24

struct pwdog_event {
	__u64 ts_ns;        /* bpf_ktime_get_ns(): CLOCK_MONOTONIC          */
	__u8  kind;         /* PWDOG_EV_*                                   */
	__u8  family;       /* 4 or 6                                       */
	__u8  tcp_flags;    /* FIN SYN RST PSH ACK URG ECE CWR (byte 13)    */
	__u8  ttl;          /* IPv4 TTL / IPv6 hop limit                    */
	__u16 sport;        /* host byte order                              */
	__u16 dport;
	__u16 ip_id;        /* IPv4 identification (0 for IPv6)             */
	__u16 window;       /* TCP window; PWDOG_EV_UDP: UDP payload length */
	__u16 frag;         /* PWDOG_FRAG_* bits                            */
	__u16 ip_len;       /* IP total / payload length                    */
	__u32 ifindex;
	__u8  saddr[16];    /* IPv4 uses the first 4 bytes                  */
	__u8  daddr[16];
	/* PWDOG_EV_FRAGMENT only (zero otherwise): */
	__u32 frag_id;      /* IPv4 identification / IPv6 fragment id       */
	__u16 frag_off;     /* offset of this fragment's payload, in bytes  */
	__u16 frag_len;     /* payload bytes this fragment carries          */
	__u8  l4_proto;     /* protocol of the fragmented datagram (6 = TCP);
			     * PWDOG_EV_UNREACH: protocol of the quoted datagram */
	__u8  data_len;     /* valid bytes in data[]                        */
	__u8  pad[2];
	__u8  data[PWDOG_FRAG_DATA];
};

/* PWDOG_EV_PAYLOAD. Shares the first 10 bytes' layout (ts_ns, kind) with
 * pwdog_event so the loader can dispatch on kind before trusting the size. */
struct pwdog_payload {
	__u64 ts_ns;
	__u8  kind;         /* PWDOG_EV_PAYLOAD                              */
	__u8  family;
	__u8  proto;        /* 6 TCP, 17 UDP                                  */
	__u8  ttl;
	__u16 sport;
	__u16 dport;
	__u16 len;          /* payload bytes in the packet (per the IP header)*/
	__u16 caplen;       /* bytes copied into data[]                      */
	__u32 seq;          /* TCP sequence number (0 for UDP)              */
	__u8  saddr[16];
	__u8  daddr[16];
	__u8  data[PWDOG_PAYLOAD_MAX];
};

/* PWDOG_EV_UNREACH reuses struct pwdog_event with the QUOTED datagram's
 * addresses and ports: saddr/sport = whoever sent the probe (the ICMP
 * error's destination), daddr/dport = our address and the closed port. */

struct pwdog_flowkey {     /* payload_flows key: one TCP conversation, one direction.
			    * Also udp_out (local -> peer, ports in host order) and
			    * udp_seen (sport 0: source, destination, port). */
	__u8  family;
	__u8  pad;
	__u16 sport;
	__u16 dport;
	__u16 pad2;
	__u8  saddr[16];
	__u8  daddr[16];
};

struct pwdog_addr {        /* blocklist key */
	__u8  family;
	__u8  pad[3];
	__u8  addr[16];
};

struct pwdog_block {       /* blocklist value (ADR-0005: every block expires) */
	__u64 expires_ns;   /* CLOCK_MONOTONIC; entry ignored once passed   */
	__u64 drops;        /* packets dropped by this entry                */
};

enum pwdog_stat {
	STAT_PACKETS = 0,   /* every frame XDP saw                          */
	STAT_TCP_EVENTS,    /* events sent to userspace                     */
	STAT_RB_FULL,       /* events lost: ring buffer full                */
	STAT_BLOCK_DROPS,   /* frames dropped by the blocklist              */
	STAT_MALFORMED,     /* headers that failed bounds/sanity checks     */
	STAT_FRAGMENTS,     /* IP fragments reported (v4 and v6)            */
	STAT_NON_TCP,       /* IP but not TCP (passed, not reported)        */
	STAT_VERIFIED,      /* verified-handshake events                    */
	STAT_LOCAL,         /* outbound-connection events                   */
	STAT_IPV6_EXT,      /* IPv6 packets carrying extension headers      */
	STAT_PAYLOADS,      /* application payload events (Phase 4)          */
	STAT_UDP_EVENTS,    /* UDP datagram events sent (ADR-0024)          */
	STAT_UDP_REPLIES,   /* inbound UDP that answered our own datagram   */
	STAT_UNREACH,       /* ICMP port-unreachable events (TC egress)     */
	STAT_EGRESS_UDP,    /* outbound UDP datagrams seen by TC egress     */
	STAT__MAX,
};

#endif
