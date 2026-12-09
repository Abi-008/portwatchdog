// SPDX-License-Identifier: MIT
/*
 * pwdog-loader: the only privileged part of PortWatchdog (ADR-0010, ADR-0011).
 *
 *   1. With CAP_BPF + CAP_NET_ADMIN + CAP_PERFMON: load the BPF object,
 *      attach XDP to one interface, the TCX egress program to the same
 *      interface (ADR-0024) and the verification tracepoint.
 *   2. Drop EVERY capability and set no_new_privs. From here on it only uses
 *      file descriptors it already holds, which need no privilege (kernel 6.5+).
 *   3. Loop: ring-buffer events -> JSON lines on stdout
 *            (packet, fragment, payload, verified, local_established,
 *             udp, unreach);
 *            commands on stdin   -> blocklist map updates.
 *
 * XDP and TCX are attached through BPF links, which the kernel removes when the last
 * fd to it closes. So if this process exits for any reason, even SIGKILL or a
 * crash, the XDP program and every block go with it: the host fails OPEN,
 * never stuck behind a stale block (safe rollback, Phase 9 goal).
 *
 * stdin protocol (one command per line, at most 127 bytes, nothing else accepted):
 *     block <ipv4|ipv6> <ttl_seconds 1..86400>
 *     unblock <ipv4|ipv6>
 *     stats
 * There is no shell anywhere on this path: the parent spawns us with an argv
 * list, and we parse the line ourselves with inet_pton and strtoul.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <linux/capability.h>
#include <net/if.h>
#include <poll.h>
#include <stdbool.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <linux/types.h>

#include "pwdog.h"
#include "pwdog.skel.h"

#define MAX_LINE 128
#define MAX_TTL  86400

static volatile sig_atomic_t stop;
static void on_signal(int sig) { (void)sig; stop = 1; }

static __u64 now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);   /* same clock as bpf_ktime_get_ns() */
	return (__u64)ts.tv_sec * 1000000000ull + (__u64)ts.tv_nsec;
}

/* Print a JSON string value. Only our own fixed strings and inet_ntop output
 * reach here, but escape anyway so a future caller can't break the framing. */
static void json_str(const char *s)
{
	putchar('"');
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;
		if (c == '"' || c == '\\')
			printf("\\%c", c);
		else if (c < 0x20)
			printf("\\u%04x", c);
		else
			putchar(c);
	}
	putchar('"');
}

static void emit_error(const char *msg)
{
	printf("{\"kind\":\"error\",\"msg\":");
	json_str(msg);
	printf("}\n");
}

static int addr_to_str(__u8 family, const __u8 *addr, char *out, size_t len)
{
	return inet_ntop(family == 4 ? AF_INET : AF_INET6, addr, out, len) ? 0 : -1;
}

static void handle_payload(const struct pwdog_payload *ev)
{
	char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
	/* Attacker bytes again: hex only, never raw, so the JSON framing holds. */
	static char hex[2 * PWDOG_PAYLOAD_MAX + 1];

	if ((ev->family != 4 && ev->family != 6) || ev->caplen > PWDOG_PAYLOAD_MAX ||
	    addr_to_str(ev->family, ev->saddr, src, sizeof(src)) ||
	    addr_to_str(ev->family, ev->daddr, dst, sizeof(dst)))
		return;
	for (unsigned i = 0; i < ev->caplen; i++)
		snprintf(hex + 2 * i, 3, "%02x", ev->data[i]);
	hex[2 * ev->caplen] = '\0';
	printf("{\"kind\":\"payload\",\"ts_ns\":%llu,\"src\":\"%s\",\"dst\":\"%s\","
	       "\"proto\":%u,\"sport\":%u,\"dport\":%u,\"ttl\":%u,\"len\":%u,\"seq\":%u,"
	       "\"data\":\"%s\"}\n",
	       (unsigned long long)ev->ts_ns, src, dst, ev->proto, ev->sport, ev->dport,
	       ev->ttl, ev->len, ev->seq, hex);
}

static int handle_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	const struct pwdog_event *ev = data;
	char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];

	if (size >= sizeof(struct pwdog_payload) &&
	    ((const struct pwdog_payload *)data)->kind == PWDOG_EV_PAYLOAD) {
		handle_payload(data);
		return 0;
	}

	if (size < sizeof(*ev) || (ev->family != 4 && ev->family != 6))
		return 0;
	if (addr_to_str(ev->family, ev->saddr, src, sizeof(src)) ||
	    addr_to_str(ev->family, ev->daddr, dst, sizeof(dst)))
		return 0;

	if (ev->kind == PWDOG_EV_PACKET) {
		printf("{\"kind\":\"packet\",\"ts_ns\":%llu,\"src\":\"%s\",\"dst\":\"%s\","
		       "\"sport\":%u,\"dport\":%u,\"flags\":%u,\"ttl\":%u,\"ip_id\":%u,"
		       "\"window\":%u,\"frag\":%u,\"ip_len\":%u,\"ifindex\":%u}\n",
		       (unsigned long long)ev->ts_ns, src, dst, ev->sport, ev->dport,
		       ev->tcp_flags, ev->ttl, ev->ip_id, ev->window, ev->frag,
		       ev->ip_len, ev->ifindex);
	} else if (ev->kind == PWDOG_EV_FRAGMENT) {
		/* Fragment payload bytes are attacker data: printed as hex only,
		 * so nothing in them can break the JSON framing. */
		char hex[2 * PWDOG_FRAG_DATA + 1];
		unsigned n = ev->data_len <= PWDOG_FRAG_DATA ? ev->data_len : 0;
		for (unsigned i = 0; i < n; i++)
			snprintf(hex + 2 * i, 3, "%02x", ev->data[i]);
		hex[2 * n] = '\0';
		printf("{\"kind\":\"fragment\",\"ts_ns\":%llu,\"src\":\"%s\",\"dst\":\"%s\","
		       "\"id\":%u,\"offset\":%u,\"len\":%u,\"mf\":%u,\"proto\":%u,"
		       "\"ttl\":%u,\"data\":\"%s\"}\n",
		       (unsigned long long)ev->ts_ns, src, dst, ev->frag_id, ev->frag_off,
		       ev->frag_len, ev->frag & PWDOG_FRAG_MF ? 1 : 0, ev->l4_proto,
		       ev->ttl, hex);
	} else if (ev->kind == PWDOG_EV_UDP) {
		printf("{\"kind\":\"udp\",\"ts_ns\":%llu,\"src\":\"%s\",\"dst\":\"%s\","
		       "\"sport\":%u,\"dport\":%u,\"ttl\":%u,\"ip_id\":%u,\"len\":%u,"
		       "\"ip_len\":%u,\"ifindex\":%u}\n",
		       (unsigned long long)ev->ts_ns, src, dst, ev->sport, ev->dport, ev->ttl,
		       ev->ip_id, ev->window, ev->ip_len, ev->ifindex);
	} else if (ev->kind == PWDOG_EV_UNREACH) {
		printf("{\"kind\":\"unreach\",\"ts_ns\":%llu,\"src\":\"%s\",\"dst\":\"%s\","
		       "\"sport\":%u,\"dport\":%u,\"proto\":%u}\n",
		       (unsigned long long)ev->ts_ns, src, dst, ev->sport, ev->dport, ev->l4_proto);
	} else if (ev->kind == PWDOG_EV_VERIFIED || ev->kind == PWDOG_EV_LOCAL) {
		printf("{\"kind\":\"%s\",\"ts_ns\":%llu,\"src\":\"%s\",\"dst\":\"%s\","
		       "\"sport\":%u,\"dport\":%u}\n",
		       ev->kind == PWDOG_EV_VERIFIED ? "verified" : "local_established",
		       (unsigned long long)ev->ts_ns, src, dst, ev->sport, ev->dport);
	}
	return 0;
}

static int parse_addr(const char *s, struct pwdog_addr *key)
{
	memset(key, 0, sizeof(*key));
	if (inet_pton(AF_INET, s, key->addr) == 1) {
		key->family = 4;
		return 0;
	}
	if (inet_pton(AF_INET6, s, key->addr) == 1) {
		/* An IPv4-mapped IPv6 address is the IPv4 host: store it as such,
		 * matching how XDP keys IPv4 packets. */
		static const __u8 mapped[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
		if (memcmp(key->addr, mapped, 12) == 0) {
			memmove(key->addr, key->addr + 12, 4);
			memset(key->addr + 4, 0, 12);
			key->family = 4;
		} else {
			key->family = 6;
		}
		return 0;
	}
	return -1;
}

static void print_stats(struct pwdog_bpf *skel)
{
	static const char *names[STAT__MAX] = {
		"packets", "tcp_events", "ringbuf_full", "block_drops",
		"malformed", "fragments", "non_tcp", "verified", "local", "ipv6_ext", "payloads",
		"udp_events", "udp_replies", "unreach", "egress_udp",
	};
	int ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0 || ncpu > 4096)
		return;
	__u64 *vals = calloc((size_t)ncpu, sizeof(__u64));
	if (!vals)
		return;
	printf("{\"kind\":\"stats\"");
	for (__u32 i = 0; i < STAT__MAX; i++) {
		__u64 sum = 0;
		if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.stats), &i, vals) == 0)
			for (int c = 0; c < ncpu; c++)
				sum += vals[c];
		printf(",\"%s\":%llu", names[i], (unsigned long long)sum);
	}
	printf("}\n");
	free(vals);
}

static void handle_command(struct pwdog_bpf *skel, char *line)
{
	char *save = NULL;
	char *cmd = strtok_r(line, " ", &save);
	char *arg1 = strtok_r(NULL, " ", &save);
	char *arg2 = strtok_r(NULL, " ", &save);
	char *extra = strtok_r(NULL, " ", &save);
	int fd = bpf_map__fd(skel->maps.blocklist);
	struct pwdog_addr key;

	if (!cmd || extra) {
		emit_error("bad command");
		return;
	}
	if (strcmp(cmd, "stats") == 0 && !arg1) {
		print_stats(skel);
		return;
	}
	if (!arg1 || parse_addr(arg1, &key)) {
		emit_error("bad address");
		return;
	}
	if (strcmp(cmd, "block") == 0 && arg2) {
		char *end = NULL;
		errno = 0;
		unsigned long ttl = strtoul(arg2, &end, 10);
		if (errno || !end || *end || arg2[0] == '-' || ttl < 1 || ttl > MAX_TTL) {
			emit_error("ttl must be 1..86400 seconds");
			return;
		}
		struct pwdog_block val = {
			.expires_ns = now_ns() + (__u64)ttl * 1000000000ull,
		};
		if (bpf_map_update_elem(fd, &key, &val, BPF_ANY)) {
			emit_error(strerror(errno));
			return;
		}
		printf("{\"kind\":\"ack\",\"cmd\":\"block\",\"addr\":");
		json_str(arg1);
		printf(",\"ttl\":%lu}\n", ttl);
	} else if (strcmp(cmd, "unblock") == 0 && !arg2) {
		int err = bpf_map_delete_elem(fd, &key);
		printf("{\"kind\":\"ack\",\"cmd\":\"unblock\",\"addr\":");
		json_str(arg1);
		printf(",\"found\":%s}\n", err ? "false" : "true");
	} else {
		emit_error("bad command");
	}
}

/* Delete blocks whose TTL has passed. XDP already ignores them; this keeps
 * the map from filling up and reports each expiry so it lands in the audit log. */
static void sweep_expired(struct pwdog_bpf *skel)
{
	int fd = bpf_map__fd(skel->maps.blocklist);
	struct pwdog_addr key, next;
	struct pwdog_block val;
	__u64 now = now_ns();
	void *prev = NULL;
	char buf[INET6_ADDRSTRLEN];

	while (bpf_map_get_next_key(fd, prev, &next) == 0) {
		key = next;
		prev = &key;
		if (bpf_map_lookup_elem(fd, &key, &val) == 0 && val.expires_ns <= now) {
			bpf_map_delete_elem(fd, &key);
			if (addr_to_str(key.family, key.addr, buf, sizeof(buf)) == 0)
				printf("{\"kind\":\"expired\",\"addr\":\"%s\",\"drops\":%llu}\n",
				       buf, (unsigned long long)val.drops);
			prev = NULL;   /* restart: iteration after a delete is undefined */
		}
	}
}

static int drop_all_capabilities(void)
{
	struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct data[2];

	memset(data, 0, sizeof(data));
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0))
		return -1;
	if (syscall(SYS_capset, &hdr, data))
		return -1;
	/* Nothing we exec (we exec nothing) could regain privilege either. */
	return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}

static int libbpf_quiet(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static void usage(void)
{
	fprintf(stderr, "usage: pwdog-loader --iface <name> [--tcp-ports P,P..] [--udp-ports P,P..]\n");
}

/* Parse "53,80,8080" into ports[]; at most 32 ports, each 1..65535. */
static int parse_ports(const char *s, __u16 *ports, int *n)
{
	char buf[256];
	size_t n_s = strlen(s);
	/* strtok_r would skip empty fields; reject them instead of guessing. */
	if (n_s == 0 || n_s >= sizeof(buf) || s[0] == ',' || s[n_s - 1] == ',' || strstr(s, ",,"))
		return -1;
	strcpy(buf, s);
	*n = 0;
	for (char *save = NULL, *tok = strtok_r(buf, ",", &save); tok;
	     tok = strtok_r(NULL, ",", &save)) {
		char *end;
		errno = 0;
		unsigned long v = strtoul(tok, &end, 10);
		if (errno || *end || end == tok || v < 1 || v > 65535 || *n >= 32)
			return -1;
		ports[(*n)++] = (__u16)v;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *iface = NULL;
	__u16 tcp_ports[32], udp_ports[32];
	int n_tcp = 0, n_udp = 0;
	struct pwdog_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct bpf_link *xdp_link = NULL, *tcx_link = NULL;
	bool with_egress = false;
	char line[MAX_LINE];
	size_t used = 0;
	int ret = 1;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--iface") == 0 && i + 1 < argc)
			iface = argv[++i];
		else if (strcmp(argv[i], "--tcp-ports") == 0 && i + 1 < argc &&
			 parse_ports(argv[i + 1], tcp_ports, &n_tcp) == 0)
			i++;
		else if (strcmp(argv[i], "--udp-ports") == 0 && i + 1 < argc &&
			 parse_ports(argv[i + 1], udp_ports, &n_udp) == 0)
			i++;
		else {
			usage();
			return 2;
		}
	}
	if (!iface || strlen(iface) >= IFNAMSIZ) {
		usage();
		return 2;
	}
	unsigned int ifindex = if_nametoindex(iface);
	if (!ifindex) {
		fprintf(stderr, "pwdog-loader: no interface %s\n", iface);
		return 2;
	}

	setvbuf(stdout, NULL, _IOLBF, 0);   /* one event per line, flushed promptly */
	libbpf_set_print(libbpf_quiet);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGPIPE, on_signal);         /* parent went away: exit, detach */

	struct stat ns;
	if (stat("/proc/self/ns/net", &ns)) {
		fprintf(stderr, "pwdog-loader: cannot read own netns: %s\n", strerror(errno));
		return 1;
	}

	/* ---- privileged phase ---- */
	/* Two tries: a kernel older than 6.6 has no TCX and refuses the egress
	 * program, which would sink the whole object. The second try leaves it
	 * out; TCP detection is unaffected and UDP reporting stays off. */
	for (int attempt = 0; attempt < 2; attempt++) {
		skel = pwdog_bpf__open();
		if (!skel) {
			fprintf(stderr, "pwdog-loader: open failed: %s\n", strerror(errno));
			goto out;
		}
		skel->rodata->target_netns = (__u32)ns.st_ino;   /* baked in before the verifier runs */
		if (attempt == 1)
			bpf_program__set_autoload(skel->progs.pwdog_egress, false);
		if (pwdog_bpf__load(skel) == 0) {
			with_egress = attempt == 0;
			break;
		}
		int err = errno;
		pwdog_bpf__destroy(skel);
		skel = NULL;
		if (attempt == 1) {
			fprintf(stderr, "pwdog-loader: load failed: %s (need CAP_BPF, CAP_PERFMON)\n",
				strerror(err));
			goto out;
		}
		fprintf(stderr, "pwdog-loader: load with the egress program failed (%s); "
			"retrying without it: UDP scan detection off\n", strerror(err));
	}
	/* Watched application ports, set before the program sees a packet. */
	for (int i = 0; i < n_tcp + n_udp; i++) {
		__u32 k = i < n_tcp ? tcp_ports[i] : udp_ports[i - n_tcp];
		__u8 v = 0;
		bpf_map_lookup_elem(bpf_map__fd(skel->maps.app_ports), &k, &v);
		v |= i < n_tcp ? PWDOG_APP_TCP : PWDOG_APP_UDP;
		if (bpf_map_update_elem(bpf_map__fd(skel->maps.app_ports), &k, &v, BPF_ANY)) {
			fprintf(stderr, "pwdog-loader: app_ports: %s\n", strerror(errno));
			goto out;
		}
	}
	xdp_link = bpf_program__attach_xdp(skel->progs.pwdog_xdp, (int)ifindex);
	if (!xdp_link) {
		fprintf(stderr, "pwdog-loader: XDP attach to %s failed: %s (need CAP_NET_ADMIN)\n",
			iface, strerror(errno));
		goto out;
	}
	/* Egress on the same NIC (ADR-0024). Failure is not fatal: XDP and the
	 * tracepoint still work; UDP reporting stays off (udp_on = 0), because
	 * without udp_out every DNS answer we receive would look like a probe. */
	const char *egress = "off";
	if (with_egress) {
		tcx_link = bpf_program__attach_tcx(skel->progs.pwdog_egress, (int)ifindex, NULL);
		if (tcx_link) {
			skel->bss->udp_on = 1;
			egress = "tcx";
		} else {
			fprintf(stderr, "pwdog-loader: TCX egress attach to %s failed: %s; "
				"UDP scan detection off\n", iface, strerror(errno));
		}
	}
	skel->links.pwdog_verify = bpf_program__attach(skel->progs.pwdog_verify);
	if (!skel->links.pwdog_verify) {
		fprintf(stderr, "pwdog-loader: tracepoint attach failed: %s\n", strerror(errno));
		goto out;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "pwdog-loader: ring buffer: %s\n", strerror(errno));
		goto out;
	}

	LIBBPF_OPTS(bpf_xdp_query_opts, q);
	const char *mode = "unknown";
	if (bpf_xdp_query((int)ifindex, 0, &q) == 0)
		mode = q.attach_mode == XDP_ATTACHED_DRV ? "native"
		     : q.attach_mode == XDP_ATTACHED_SKB ? "generic"
		     : q.attach_mode == XDP_ATTACHED_HW  ? "offload" : "unknown";

	if (drop_all_capabilities()) {
		fprintf(stderr, "pwdog-loader: could not drop capabilities: %s\n", strerror(errno));
		goto out;
	}
	/* ---- unprivileged from here on ---- */

	printf("{\"kind\":\"ready\",\"iface\":");
	json_str(iface);
	printf(",\"ifindex\":%u,\"mode\":\"%s\",\"egress\":\"%s\"}\n", ifindex, mode, egress);

	struct pollfd fds[2] = {
		{ .fd = ring_buffer__epoll_fd(rb), .events = POLLIN },
		{ .fd = STDIN_FILENO, .events = POLLIN },
	};
	__u64 last_sweep = now_ns();
	while (!stop) {
		int n = poll(fds, 2, 500);
		if (n < 0 && errno != EINTR)
			break;
		ring_buffer__consume(rb);
		if (fds[1].revents & (POLLIN | POLLHUP)) {
			ssize_t got = read(STDIN_FILENO, line + used, sizeof(line) - 1 - used);
			if (got <= 0)
				break;               /* parent closed stdin: shut down */
			used += (size_t)got;
			line[used] = '\0';
			char *nl;
			while ((nl = memchr(line, '\n', used)) != NULL) {
				*nl = '\0';
				size_t len = (size_t)(nl - line);
				if (len && line[len - 1] == '\r')
					line[len - 1] = '\0';
				handle_command(skel, line);
				used -= len + 1;
				memmove(line, nl + 1, used);
				line[used] = '\0';
			}
			if (used == sizeof(line) - 1) {   /* no newline in 127 bytes */
				emit_error("line too long");
				used = 0;
			}
		}
		if (now_ns() - last_sweep >= 1000000000ull) {
			sweep_expired(skel);
			last_sweep = now_ns();
		}
	}
	ring_buffer__consume(rb);
	print_stats(skel);
	ret = 0;
out:
	ring_buffer__free(rb);
	bpf_link__destroy(tcx_link);
	bpf_link__destroy(xdp_link);   /* detach: traffic flows normally again */
	pwdog_bpf__destroy(skel);
	return ret;
}
