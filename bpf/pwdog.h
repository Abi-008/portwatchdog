/* SPDX-License-Identifier: (MIT OR GPL-2.0) */
/* Types shared by the kernel programs (pwdog.bpf.c) and the loader (pwdog_loader.c).
 * Only fixed-width __uN types, so both sides agree on the layout byte for byte. */
#ifndef PWDOG_H
#define PWDOG_H

#define PWDOG_EV_PACKET   1  /* one TCP segment seen by XDP              */
#define PWDOG_EV_VERIFIED 2  /* kernel TCP: SYN_RECV -> ESTABLISHED (ADR-0009) */
#define PWDOG_EV_LOCAL    3  /* kernel TCP: SYN_SENT -> ESTABLISHED (we connected out) */

#define PWDOG_FRAG_MF   0x1  /* more-fragments bit set                    */
#define PWDOG_FRAG_DF   0x2  /* don't-fragment bit set                    */

struct pwdog_event {
	__u64 ts_ns;        /* bpf_ktime_get_ns(): CLOCK_MONOTONIC          */
	__u8  kind;         /* PWDOG_EV_*                                   */
	__u8  family;       /* 4 or 6                                       */
	__u8  tcp_flags;    /* FIN SYN RST PSH ACK URG ECE CWR (byte 13)    */
	__u8  ttl;          /* IPv4 TTL / IPv6 hop limit                    */
	__u16 sport;        /* host byte order                              */
	__u16 dport;
	__u16 ip_id;        /* IPv4 identification (0 for IPv6)             */
	__u16 window;       /* TCP window                                   */
	__u16 frag;         /* PWDOG_FRAG_* bits                            */
	__u16 ip_len;       /* IP total / payload length                    */
	__u32 ifindex;
	__u8  saddr[16];    /* IPv4 uses the first 4 bytes                  */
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
	STAT_FRAGMENTS,     /* non-first IPv4 fragments (no TCP header)     */
	STAT_NON_TCP,       /* IP but not TCP (passed, not reported)        */
	STAT_VERIFIED,      /* verified-handshake events                    */
	STAT_LOCAL,         /* outbound-connection events                   */
	STAT__MAX,
};

#endif
