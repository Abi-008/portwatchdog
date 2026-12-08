"""A set of IP networks with fast membership tests (used for the allowlist).

The allowlist is the last line of defence against blocking the wrong host: an
address on it is never blocked, whatever the evidence (ADR-0001). So parsing is
strict. A typo must be an error at startup, not a silently different network.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# An allowlist entry wider than this almost certainly is a mistake (0.0.0.0/0
# would mean "never block anyone"), so it is refused rather than trusted.
MIN_PREFIX = {4: 8, 6: 16}


class NetSetError(ValueError):
    """An allowlist entry is malformed or too broad."""


def parse_network(text: str) -> IPNetwork:
    """Parse one CIDR entry strictly.

    Rejects host bits set ("10.0.0.5/24" is ambiguous: did you mean the host
    or the network?) and prefixes wider than /8 (IPv4) or /16 (IPv6).
    A bare address is accepted as a single-host network (/32 or /128).
    """
    if not isinstance(text, str):
        raise NetSetError(f"network must be a string, got {type(text).__name__}")
    try:
        net = ipaddress.ip_network(text.strip(), strict=True)
    except ValueError as exc:
        raise NetSetError(f"{text!r}: {exc}") from None
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise NetSetError(
            f"{text!r}: prefix /{net.prefixlen} is wider than the allowed "
            f"/{MIN_PREFIX[net.version]} for IPv{net.version}"
        )
    return net


@dataclass(frozen=True)
class NetSet:
    """Immutable set of networks. `addr in netset` is O(number of distinct prefix lengths)."""

    networks: tuple[IPNetwork, ...] = ()
    # prefix-length index: {(version, prefixlen): {network_int, ...}}
    _index: dict[tuple[int, int], frozenset[int]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        index: dict[tuple[int, int], set[int]] = {}
        for net in self.networks:
            index.setdefault((net.version, net.prefixlen), set()).add(int(net.network_address))
        object.__setattr__(self, "_index", {k: frozenset(v) for k, v in index.items()})

    @classmethod
    def parse(cls, entries: Iterable[str]) -> NetSet:
        """Parse every entry, reporting all bad ones at once."""
        nets: list[IPNetwork] = []
        errors: list[str] = []
        for entry in entries:
            try:
                nets.append(parse_network(entry))
            except NetSetError as exc:
                errors.append(str(exc))
        if errors:
            raise NetSetError("; ".join(errors))
        return cls(tuple(sorted(set(nets), key=lambda n: (n.version, n))))

    def __contains__(self, addr: object) -> bool:
        if isinstance(addr, str):
            try:
                addr = ipaddress.ip_address(addr)
            except ValueError:
                return False
        if not isinstance(addr, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            return False
        # An IPv4-mapped IPv6 address (::ffff:10.0.0.1) is the IPv4 host.
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        value = int(addr)
        bits = addr.max_prefixlen
        for (version, prefixlen), nets in self._index.items():
            if version != addr.version:
                continue
            mask = ((1 << prefixlen) - 1) << (bits - prefixlen) if prefixlen else 0
            if value & mask in nets:
                return True
        return False

    def __len__(self) -> int:
        return len(self.networks)

    def as_strings(self) -> list[str]:
        return [str(n) for n in self.networks]
