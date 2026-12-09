"""Enforcement gate: who gets blocked, for how long, and who never does (Phase 9)."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from pwdog.config_manager import EnforcementConfig, ProfilerConfig
from pwdog.gate import BlockRefused, Gate, default_gateways, dns_servers, not_a_host
from pwdog.netset import NetSet
from pwdog.profiler import Profiler
from pwdog.signature_scan_detector import Alert

T0 = 1_800_000_000.0
ATTACKER = "10.10.10.20"
GATEWAY = ipaddress.ip_address("10.10.10.1")


def alert(kind: str, src: str = ATTACKER) -> Alert:
    return Alert(type=kind, src=ipaddress.ip_address(src), ts=1.0, distinct_ports=10,
                 sample_ports=[22, 80], probes=10, first_seen=0.0, ttl_values=[64],
                 window_values=[], reason="test")  # fmt: skip


class Lab:
    """A gate wired to fakes instead of the loader."""

    def __init__(self, mode: str = "enforce", allow: list[str] | None = None, **cfg) -> None:
        self.mode = mode
        self.allow = NetSet.parse(allow or [])
        self.applied: list[tuple[str, int]] = []
        self.removed: list[str] = []
        self.profiler = Profiler(ProfilerConfig(), None)
        self.gate = Gate(
            EnforcementConfig(**cfg),
            mode=lambda: self.mode,
            allowlisted=lambda a: a in self.allow,
            protected={GATEWAY, ipaddress.ip_address("10.10.10.10")},
            apply=lambda a, ttl: self.applied.append((str(a), ttl)),
            remove=lambda a: self.removed.append(str(a)),
            half_life=self.profiler.half_life,
            high_score=70.0,
        )

    def attack(self, src: str = ATTACKER, now: float = T0, bound: bool = True) -> list[dict]:
        """Web recon (60) + path sweep (30) = 90: high risk.

        bound=True: the requests came inside kernel-verified connections, so
        the evidence is the source's own. bound=False: the same alerts from
        payloads outside any verified connection (forgeable).
        """
        if bound:
            self.profiler.handshake_verified(ipaddress.ip_address(src), now)
        out = []
        for kind in ("http_recon_path", "http_path_sweep"):
            prof, _ = self.profiler.observe(alert(kind, src), now)
            assert prof is not None
            if bound:
                self.profiler.observe_bound(alert(kind, src), now)
            out += self.gate.consider(prof, now)
        return out


# ---------------------------------------------------------------- the rule


def test_verified_high_risk_source_is_blocked_with_evidence() -> None:
    lab = Lab()
    (block,) = lab.attack()
    assert lab.applied == [(ATTACKER, 600)]
    assert block["event"] == "block" and block["rule"] == "verified_high_risk"
    assert block["identity"] == "verified" and block["threat_score"] == 90.0
    assert block["connection_score"] == 90.0
    assert block["connection_evidence"] == {"http_recon_path": 1, "http_path_sweep": 1}
    assert block["scan_counts"] == {"http_recon_path": 1, "http_path_sweep": 1}
    assert [r["type"] for r in block["recent"]] == ["http_recon_path", "http_path_sweep"]
    assert block["expires"] == T0 + 600 and block["by"] == "auto" and block["offence"] == 1
    assert lab.gate.blocks(T0 + 100) == [{"ip": ATTACKER, "ttl": 600, "since": T0, "by": "auto",
                                           "offence": 1, "remaining": 500}]  # fmt: skip


def test_spoofable_source_is_never_blocked_however_bad() -> None:
    lab = Lab()
    assert lab.attack(bound=False) == []  # high risk, but no evidence from a real connection
    assert lab.applied == []


def test_forged_scans_then_an_innocent_connection_do_not_block() -> None:
    """Lab finding: forge scans 'from' X, wait for X to connect normally.

    X's ordinary score is high and its address is verified, but none of the
    evidence came through X's own connections, so the gate must not act.
    """
    lab = Lab()
    for kind in ("invalid_flags", "xmas_scan", "fragment_overlap"):  # all forgeable
        lab.profiler.observe(alert(kind), T0)
    prof = lab.profiler.handshake_verified(ipaddress.ip_address(ATTACKER), T0 + 5)
    assert prof is not None and prof.reputation == "high" and prof.identity == "verified"
    assert lab.gate.consider(prof, T0 + 5) == []
    assert lab.applied == []
    assert lab.profiler.handshake_verified(ipaddress.ip_address(ATTACKER), T0 + 6) is None


def test_bound_evidence_decays_like_the_threat_score() -> None:
    lab = Lab()
    lab.attack()
    lab.gate.unblock(ATTACKER, "uid 0")
    prof = lab.profiler.profiles[ATTACKER]
    assert prof.bound_score_at_time(T0 + 86400, lab.profiler.half_life) == pytest.approx(45.0)
    assert lab.gate.consider(prof, T0 + 86400) == []  # a day later: no longer enough


def test_medium_risk_is_not_enough() -> None:
    lab = Lab()
    lab.profiler.handshake_verified(ipaddress.ip_address(ATTACKER), T0)
    prof, _ = lab.profiler.observe(alert("http_path_sweep"), T0)
    lab.profiler.observe_bound(alert("http_path_sweep"), T0)  # 30: medium
    assert prof is not None and lab.gate.consider(prof, T0) == []


def test_already_blocked_source_is_not_blocked_twice() -> None:
    lab = Lab()
    lab.attack()
    prof, _ = lab.profiler.observe(alert("http_scanner_ua"), T0 + 1)
    lab.profiler.observe_bound(alert("http_scanner_ua"), T0 + 1)
    assert prof is not None and lab.gate.consider(prof, T0 + 1) == []
    assert len(lab.applied) == 1


# ---------------------------------------------------------------- never blocked


@pytest.mark.parametrize("src", ["10.10.10.1", "10.10.10.10"])
def test_gateway_dns_and_own_addresses_are_protected(src: str) -> None:
    lab = Lab()
    assert lab.attack(src=src) == []
    assert lab.applied == []


def test_allowlisted_source_is_never_blocked_even_by_hand() -> None:
    lab = Lab(allow=["10.10.10.16/28"])
    assert lab.attack() == []
    with pytest.raises(BlockRefused, match="allowlisted"):
        lab.gate.manual_block(ATTACKER, 60, "uid 1000", T0, None)
    with pytest.raises(BlockRefused, match="protected"):
        lab.gate.manual_block("10.10.10.1", 60, "uid 1000", T0, None)
    assert lab.applied == [] and lab.gate.counters["refused"] == 2


@pytest.mark.parametrize(
    "ip,why",
    [
        ("0.0.0.0", "unspecified"),  # noqa: S104
        ("127.0.0.1", "loopback"), ("224.0.0.1", "multicast"),
        ("255.255.255.255", "broadcast"), ("240.0.0.1", "reserved"), ("::1", "loopback"),
    ],
)  # fmt: skip
def test_non_host_addresses_are_never_targets(ip: str, why: str) -> None:
    assert why in (not_a_host(ipaddress.ip_address(ip)) or "")
    with pytest.raises(BlockRefused):
        Lab().gate.manual_block(ip, 60, "uid 0", T0, None)


# ---------------------------------------------------------------- expiry, escalation, rollback


def test_repeat_offences_double_the_ttl_up_to_the_cap() -> None:
    lab = Lab(base_ttl=600, max_ttl=2000)
    now = T0
    for expected in (600, 1200, 2000, 2000):
        lab.attack(now=now)
        assert lab.applied[-1] == (ATTACKER, expected)
        lab.gate.expired(ATTACKER)  # the loader swept it
        now += expected + 1
    assert [b[1] for b in lab.applied] == [600, 1200, 2000, 2000]


def test_unblock_and_unblock_all_roll_back() -> None:
    lab = Lab()
    lab.attack()
    lab.attack(src="10.10.10.30")
    rec = lab.gate.unblock(ATTACKER, "uid 1000 pid 1")
    assert rec == {"event": "unblock", "src": ATTACKER, "by": "uid 1000 pid 1",
                   "was_blocked": True}  # fmt: skip
    assert [r["src"] for r in lab.gate.unblock_all("uid 1000")] == ["10.10.10.30"]
    assert lab.removed == [ATTACKER, "10.10.10.30"]
    assert lab.gate.blocks(T0) == []
    # Unblocking something we don't know about still clears the kernel entry.
    assert lab.gate.unblock("10.9.9.9", "uid 0")["was_blocked"] is False
    assert lab.removed[-1] == "10.9.9.9"


def test_expired_blocks_leave_the_list() -> None:
    lab = Lab()
    lab.attack()
    assert lab.gate.blocks(T0 + 601) == []  # past expiry even before the sweep
    lab.gate.expired(ATTACKER)
    assert ATTACKER not in lab.gate.active


def test_manual_blocks_are_not_offences() -> None:
    """Phase 9 follow-up: an operator's block is a judgement, not evidence.

    It used to bump the offence counter, so one test block (or a hunch)
    silently doubled the next automatic block of that source.
    """
    lab = Lab(base_ttl=600, max_ttl=86400)
    # Manual first: default TTL is the would-be first offence, but no offence is recorded.
    rec = lab.gate.manual_block(ATTACKER, None, "uid 1000 pid 7", T0, None)
    assert rec["ttl"] == 600 and rec["offence"] == 0 and rec["prior_offences"] == 0
    assert lab.gate.blocks(T0)[0]["offence"] == 0
    lab.gate.unblock(ATTACKER, "uid 1000 pid 7", T0 + 1)
    (auto1,) = lab.attack(now=T0 + 10)
    assert auto1["offence"] == 1 and auto1["ttl"] == 600  # not 1200
    lab.gate.expired(ATTACKER)
    # Manual between two automatic blocks: shows the history, doesn't extend it.
    rec = lab.gate.manual_block(ATTACKER, None, "uid 0", T0 + 700, None)
    assert rec["offence"] == 0 and rec["prior_offences"] == 1 and rec["ttl"] == 1200
    lab.gate.manual_block(ATTACKER, 60, "uid 0", T0 + 701, None)  # a re-block too
    lab.gate.expired(ATTACKER)
    (auto2,) = lab.attack(now=T0 + 2000)
    assert auto2["offence"] == 2 and auto2["ttl"] == 1200  # not 2400 or 4800
    assert lab.gate.offences == {ATTACKER: 2}


# ---------------------------------------------------------------- modes and safety valves


def test_alert_only_mode_reports_would_block_once() -> None:
    lab = Lab(mode="alert_only")
    (would,) = lab.attack()
    assert would["event"] == "would_block" and would["mode"] == "alert_only"
    assert lab.applied == []
    prof, _ = lab.profiler.observe(alert("http_scanner_ua"), T0 + 10)
    assert prof is not None and lab.gate.consider(prof, T0 + 10) == []  # not repeated
    with pytest.raises(BlockRefused, match="alert_only"):
        lab.gate.manual_block(ATTACKER, 60, "uid 1000", T0, None)


def test_circuit_breaker_pauses_automatic_blocking() -> None:
    lab = Lab(max_blocks_per_minute=3)
    for i in range(3):
        assert lab.attack(src=f"10.20.0.{i}")[0]["event"] == "block"
    (paused,) = lab.attack(src="10.20.0.9")
    assert paused["event"] == "enforcement_paused" and paused["next"] == "10.20.0.9"
    assert lab.attack(src="10.20.0.10") == []  # still paused, silently
    assert len(lab.applied) == 3
    # The operator can still act by hand, and can re-arm automation.
    lab.gate.manual_block("10.20.0.10", 60, "uid 1000", T0, None)
    lab.gate.resume()
    assert lab.attack(src="10.20.0.11", now=T0 + 61)[0]["event"] == "block"


def test_block_limit_is_enforced() -> None:
    lab = Lab(max_blocks=1)
    lab.attack()
    (refused,) = lab.attack(src="10.20.0.1")
    assert refused["event"] == "block_refused" and "limit" in refused["reason"]
    with pytest.raises(BlockRefused, match="limit"):
        lab.gate.manual_block("10.20.0.2", 60, "uid 0", T0, None)


def test_manual_block_ttl_and_evidence() -> None:
    lab = Lab()
    prof, _ = lab.profiler.observe(alert("syn_scan"), T0)
    rec = lab.gate.manual_block(ATTACKER, 120, "uid 1000 pid 7", T0, prof)
    assert rec["rule"] == "manual" and rec["ttl"] == 120 and rec["by"] == "uid 1000 pid 7"
    assert rec["identity"] == "unverified"  # an operator's call, recorded as such
    with pytest.raises(BlockRefused, match="ttl"):
        lab.gate.manual_block("10.20.0.5", 999999, "uid 0", T0, None)


# ---------------------------------------------------------------- gateway / DNS discovery


def test_default_gateway_and_dns_discovery(tmp_path: Path) -> None:
    route = tmp_path / "route"
    route.write_text(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "ens33\t00000000\t0202A8C0\t0003\t0\t0\t100\t00000000\n"  # default via 192.168.2.2
        "ens160\t000A0A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"
    )
    assert default_gateways(route) == {ipaddress.ip_address("192.168.2.2")}
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("# c\nnameserver 127.0.0.53\nnameserver fe80::1%ens33\nsearch lan\n")
    assert dns_servers([resolv, tmp_path / "missing"]) == {
        ipaddress.ip_address("127.0.0.53"), ipaddress.ip_address("fe80::1")}  # fmt: skip
    assert default_gateways(tmp_path / "missing") == set()


def test_unblock_is_not_undone_by_old_evidence() -> None:
    """Lab finding (Phase 9 re-run): one late nikto request after `ctl unblock`
    re-blocked the source 0.7 s later with a doubled TTL and the same
    connection evidence. Any new alert re-ran the gate on a bound score that
    was still high from the evidence just unblocked."""
    lab = Lab(base_ttl=60)
    lab.attack()
    lab.gate.unblock(ATTACKER, "uid 1000", now=T0 + 10)
    # A forgeable alert afterwards (no new connection-bound evidence).
    prof, _ = lab.profiler.observe(alert("xmas_scan"), T0 + 11)
    assert prof is not None and lab.gate.consider(prof, T0 + 11) == []
    assert lab.applied == [(ATTACKER, 60)]
    # New evidence from the source's own connections blocks again, escalated.
    lab.attack(now=T0 + 20)
    assert lab.applied[-1] == (ATTACKER, 120)


def test_forged_scans_after_expiry_do_not_reblock_on_served_evidence() -> None:
    """After a block runs out, forged scans 'from' the source must not re-block
    it on the connection evidence it was already blocked for."""
    lab = Lab(base_ttl=60)
    lab.attack()
    lab.gate.expired(ATTACKER)
    prof, _ = lab.profiler.observe(alert("invalid_flags"), T0 + 61)
    assert prof is not None and lab.gate.consider(prof, T0 + 61) == []
    assert lab.applied == [(ATTACKER, 60)]
