# ADR-0023: The sensor service cannot use the network: no IP sockets, and every IP packet of its cgroup dropped

- Status: accepted (2026-12-09)
- Refines: ADR-0021 (service sandbox), ADR-0017 (offline GeoIP)
- Replaces in v1: an engine running as root with full network access, which
  sent every attacker address to ipinfo.io

## Context

The sensor parses attacker-controlled bytes all day: TCP headers, fragment
pieces, DNS questions, HTTP requests. Assume one day a parser bug lets an
attacker run code inside the Python process. ADR-0021 already makes sure
that code holds no capability and cannot gain one. What it could still do
is talk to the network: phone home to the attacker, send the logs and
attacker profiles out, or use the defender's host to attack others.

The sensor has no reason to talk to the network. It *watches* the network
through XDP, which runs in the NIC driver, and through the kernel's TCP
state tracepoint. Neither needs a socket. GeoIP has been offline since
ADR-0017. Its only IP socket was `ioctl(SIOCGIFADDR)` on an AF_INET socket,
used once at start to learn its own IPv4 address. That one call is why
ADR-0021's unit still allowed `AF_INET` and `AF_INET6`, and why
THREAT-MODEL.md §9 said "no egress" was a promise of the code, not
something the system enforced.

Options considered:

1. **`PrivateNetwork=yes`.** systemd gives the service a new, empty network
   namespace with only a loopback interface. Strongest isolation, but the
   sensor must attach XDP to `ens160`, and `ens160` does not exist in the
   new namespace. (Reproduce it without sudo: `unshare -rn ip link` lists
   only `lo`.) The tracepoint's network-namespace filter would also see
   the wrong namespace. Rejected: incompatible with the design.
2. **`RestrictAddressFamilies=` without AF_INET/AF_INET6.** systemd installs
   a seccomp filter: `socket()` for any other family fails with
   EAFNOSUPPORT. Needs the address lookup moved off AF_INET.
3. **`IPAddressDeny=any`.** systemd attaches two cgroup BPF programs
   (`cgroup_skb` ingress and egress) to the service's cgroup. They drop
   every IP packet sent or received by sockets belonging to that cgroup.
   `connect()` fails with EPERM.

## Decision

Options 2 and 3 together, and code changes that make them possible.

- The unit sets `RestrictAddressFamilies=AF_UNIX AF_NETLINK` and
  `IPAddressDeny=any`, with no `IPAddressAllow=`.
  - AF_UNIX: the control socket (ADR-0019) and journald.
  - AF_NETLINK: reading interface addresses, and libbpf's
    `bpf_xdp_query()` that reports the XDP mode. Netlink is a channel to
    the kernel, not to the network. Changing routes or links over it needs
    CAP_NET_ADMIN, which every process of the service has dropped by then.
  - Not AF_INET/AF_INET6 (no TCP, UDP, ICMP or raw IP sockets) and not
    AF_PACKET (no raw frames).
- New module `src/pwdog/ifaddr.py` reads the interface's addresses with one
  rtnetlink `RTM_GETADDR` dump, IPv4 and IPv6 alike, and checks every
  length and offset in the reply. The interface index comes from sysfs,
  after validating the name. `sensor.local_addresses()` uses it.
- The sensor checks the sandbox from the inside. After dropping its
  capabilities it tries to create an AF_INET and an AF_INET6 socket.
  `ip_sockets_refused` is true only if both fail with a "not allowed"
  error. The result is in the `started` event and in `pwdog status`
  ("network sandbox: IP sockets refused"). Run by hand (`make run`) it
  says "off", which is correct.
- The loader is a child process in the same cgroup and inherits the same
  seccomp filter. It needs no IP socket: link-based XDP attach is a `bpf()`
  call, and only `bpf_xdp_query()` uses netlink.

**Why two layers.** They are different kernel mechanisms checked at
different moments. Layer 1 is seccomp, checked when `socket()` is called.
Layer 2 is cgroup BPF, checked for each packet. A misconfigured unit, a
future change that adds AF_INET back "just for one call", or a way to make
a socket that seccomp never sees still runs into the packet filter. A
socket handed in by another process is covered by neither, because the
kernel records a socket's cgroup when it is created. The sensor never
accepts file descriptors: the control protocol reads bytes with `recv()`,
and the kernel discards any descriptors sent that way.

**Why XDP keeps working.** XDP runs in the driver, on every frame of the
interface, before the kernel builds a socket buffer or knows which
cgroup's socket a packet belongs to. Cgroup filters and seccomp both act on
the service's own system calls and sockets. The verification tracepoint
fires for every TCP socket on the host, whoever owns it. Neither layer
touches what the sensor observes, only what it can send.

## Consequences

- "The sensor makes no network connections" (THREAT-MODEL §9) is now
  enforced by the kernel instead of being a property of the code.
- A code-execution bug in the sensor gets no capability (ADR-0021) and no
  network: it can't exfiltrate logs or profiles, phone home, or scan from
  the defender's host. What it can still do is write to its own three
  directories and lie in its own alerts.
- Any future feature that needs the network from the sensor (online threat
  intel, a remote log shipper) has to be a separate process with its own
  unit. That is intended: the process that parses attacker bytes stays
  offline.
- `make check-sandbox` (sudo) proves each layer on its own. It runs one TCP
  connect probe as `pwdog` three times: with no restriction (must
  connect), with only the address-family filter (`socket()` →
  EAFNOSUPPORT), and with only `IPAddressDeny=any` (`connect()` → EPERM).
  Then it prints the installed unit's settings and the sensor's own
  report.
- Tests: `tests/test_ifaddr.py` covers parsing, malformed replies, bad
  names, live loopback, and the probe with and without a seccomp
  stand-in. `tests/test_cli.py` checks the unit's settings.
  `tests/no_inet.py` is a seccomp filter that refuses AF_INET/AF_INET6
  like the unit does. A kernel test runs the sensor service-style under it:
  the address is found, XDP attaches, a scan is detected, and status
  reports the sandbox.
- Needs a reinstall (`make install-service`) to take effect.

## Lab result (pwdog-dev, 2026-12-09)

`make check-sandbox` passed (each layer blocked on its own). The running
service reported `ip_sockets_refused: true` and found its addresses
(10.10.10.10 and its fe80:: address) without an IP socket. All capability
sets were 0. `systemd-analyze security` went from 1.8 to 1.3. The core
regression passed 19/19 against the service, with 0 false positives and 0
stray alerts. Details: `notes/harness/results-adr0023.md`.
