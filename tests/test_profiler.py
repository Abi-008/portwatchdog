"""Attacker profiler: scoring, decay, reputation, OS hint, GeoIP, persistence, CLI (Phase 6)."""

from __future__ import annotations

import ipaddress
import json
import os
import stat
from pathlib import Path

import pytest

from pwdog import profiles as cli
from pwdog.config_manager import ProfilerConfig
from pwdog.profiler import (
    MAX_SCORE,
    STORE_NAME,
    GeoIP,
    Profiler,
    os_hint,
    profile_from_dict,
    scope,
)
from pwdog.signature_scan_detector import Alert

ATTACKER = ipaddress.ip_address("10.10.10.20")
HOUR = 3600.0
T0 = 1_800_000_000.0


def alert(kind: str = "syn_scan", src: str = "10.10.10.20", ttls=(64,), windows=()) -> Alert:
    return Alert(
        type=kind,
        src=ipaddress.ip_address(src),
        ts=1.0,
        distinct_ports=10,
        sample_ports=[21, 22, 80],
        probes=10,
        first_seen=0.0,
        ttl_values=list(ttls),
        window_values=list(windows),
        reason="test",
    )


def make(tmp_path: Path | None = None, **kw) -> Profiler:
    store = tmp_path / STORE_NAME if tmp_path is not None else None
    return Profiler(ProfilerConfig(**kw), store)


# ---------------------------------------------------------------- scoring


def test_first_alert_of_a_type_counts_double() -> None:
    p = make()
    prof, _ = p.observe(alert("syn_scan"), T0)  # medium 15, new type x2
    assert prof is not None and prof.score == 30.0
    p.observe(alert("syn_scan"), T0)  # same type again: 15
    assert prof.score == 45.0
    p.observe(alert("dns_any_query"), T0)  # low 5, new type x2
    assert prof.score == 55.0
    assert prof.scan_counts == {"syn_scan": 2, "dns_any_query": 1}
    assert prof.alerts == 3


def test_score_halves_every_half_life_and_caps_at_100() -> None:
    p = make(half_life_hours=24)
    prof, _ = p.observe(alert("syn_scan"), T0)
    assert prof is not None
    assert prof.score_at_time(T0 + 24 * HOUR, p.half_life) == pytest.approx(15.0)
    assert prof.score_at_time(T0 + 48 * HOUR, p.half_life) == pytest.approx(7.5)
    for kind in ("invalid_flags", "tiny_fragment", "fragment_overlap", "http_recon_path"):
        p.observe(alert(kind), T0)
    assert prof.score == MAX_SCORE
    assert prof.peak_score == MAX_SCORE


def test_new_alert_adds_to_the_decayed_score() -> None:
    p = make(half_life_hours=1)
    prof, _ = p.observe(alert("syn_scan"), T0)  # 30
    p.observe(alert("syn_scan"), T0 + HOUR)  # 30 halves to 15, +15
    assert prof is not None and prof.score == pytest.approx(30.0)


def test_reputation_rises_with_one_event_per_change() -> None:
    p = make(medium_score=30, high_score=70)
    _, ev = p.observe(alert("dns_any_query"), T0)  # 10: still low
    assert ev == []
    _, ev = p.observe(alert("syn_scan"), T0)  # 40: medium
    assert [(e["from"], e["to"]) for e in ev] == [("low", "medium")]
    assert ev[0]["event"] == "reputation" and ev[0]["src"] == "10.10.10.20"
    _, ev = p.observe(alert("syn_scan"), T0)  # 55: still medium
    assert ev == []
    prof, ev = p.observe(alert("http_recon_path"), T0)  # 115 -> 100: high
    assert [(e["from"], e["to"]) for e in ev] == [("medium", "high")]
    assert prof is not None and prof.reputation == "high"


def test_reputation_decays_back_down() -> None:
    p = make(half_life_hours=1, medium_score=30, high_score=70)
    for kind in ("syn_scan", "fin_scan", "xmas_scan"):
        p.observe(alert(kind), T0)  # 90: high
    assert p.decay(T0 + 0.5 * HOUR) == []  # 63.6: under 70 but inside the band (63)
    down = p.decay(T0 + 0.6 * HOUR)  # 59.4
    assert down[0]["to"] == "medium" and down[0]["wall"] == round(T0 + 0.6 * HOUR, 3)
    assert p.decay(T0 + 0.7 * HOUR) == []  # still medium: no repeat event
    assert p.decay(T0 + 2 * HOUR)[0]["to"] == "low"  # 22.5


def test_score_on_a_threshold_does_not_flap() -> None:
    """Lab, Phase 6: a first slow_scan scores exactly 30 = medium_score. Decay
    took it to 29.9997 a second later and the sensor demoted the source to low."""
    p = make(medium_score=30, high_score=70)
    prof, ev = p.observe(alert("slow_scan"), T0)
    assert prof is not None and prof.score == 30.0 and ev[0]["to"] == "medium"
    assert p.decay(T0 + 10) == []  # 29.998: still medium
    assert p.decay(T0 + 3 * HOUR) == []  # 27.5: inside the band
    assert p.decay(T0 + 4 * HOUR)[0]["to"] == "low"  # 26.7: below 27


def test_disabled_profiler_does_nothing() -> None:
    p = make(enabled=False)
    assert p.observe(alert(), T0) == (None, [])
    assert p.profiles == {}


# ---------------------------------------------------------------- identity, bounds


def test_handshake_marks_identity_verified_before_or_after_the_alert() -> None:
    p = make()
    prof, _ = p.observe(alert(src="10.0.0.1"), T0)
    p.handshake_verified(ipaddress.ip_address("10.0.0.1"), T0 + 1)
    assert prof is not None and prof.identity == "verified" and prof.verified_at == T0 + 1
    # dirb connects first, gets flagged later: the profile still learns it.
    p.handshake_verified(ipaddress.ip_address("10.0.0.2"), T0)
    later, _ = p.observe(alert(src="10.0.0.2"), T0 + 5)
    assert later is not None and later.identity == "verified"
    spoofed, ev = p.observe(alert(src="10.0.0.3"), T0)
    assert spoofed is not None and spoofed.identity == "unverified"


def test_full_store_evicts_the_lowest_score_not_the_oldest() -> None:
    p = make(max_profiles=64)
    p.observe(alert("invalid_flags", src="192.0.2.1"), T0)  # the real attacker, first in
    for i in range(80):  # a flood of weak, spoofed sources afterwards
        p.observe(alert("dns_any_query", src=f"198.51.100.{i}"), T0 + 1 + i)
    assert len(p.profiles) == 64
    assert "192.0.2.1" in p.profiles
    assert p.evicted == 17


def test_history_and_samples_are_bounded() -> None:
    p = make(history=5)
    for i in range(20):
        prof, _ = p.observe(alert(ttls=(40 + i,)), T0 + i)
    assert prof is not None
    assert len(prof.scans) == 5 and prof.scans[-1]["wall"] == T0 + 19
    assert prof.ttls == list(range(40, 60))


# ---------------------------------------------------------------- fingerprint


def test_os_hint_from_initial_ttl() -> None:
    assert os_hint([], []) is None
    linux = os_hint([61], [64240])
    assert linux is not None and linux["initial_ttl"] == 64 and linux["hops"] == 3
    assert linux["os_guess"] == "Linux, macOS or BSD" and linux["confidence"] == "medium"
    win = os_hint([117], [])
    assert win is not None and win["os_guess"] == "Windows" and win["hops"] == 11
    assert os_hint([250], []) is not None and os_hint([250], [])["initial_ttl"] == 255


def test_os_hint_flags_raw_packet_scanners() -> None:
    hint = os_hint([37, 44, 52, 58], [1024])  # nmap -sS: varying TTL, window 1024
    assert hint is not None and hint["confidence"] == "low"
    assert any("TTL varies" in h for h in hint["tool_hints"])
    assert any("nmap-style" in h for h in hint["tool_hints"])


# ---------------------------------------------------------------- GeoIP


def test_private_addresses_get_a_scope_not_a_location() -> None:
    geo = GeoIP()
    assert geo.lookup(ATTACKER) == {"scope": "private"}
    assert scope(ipaddress.ip_address("127.0.0.1")) == "loopback"
    assert scope(ipaddress.ip_address("fe80::1")) == "link-local"
    assert geo.lookup(ipaddress.ip_address("8.8.8.8")) == {"scope": "global", "found": False}


def _mmdb(path: Path, kind: str, data: dict[str, dict]) -> Path:
    writer_mod = pytest.importorskip("mmdb_writer")
    netaddr = pytest.importorskip("netaddr")
    w = writer_mod.MMDBWriter(ip_version=6, database_type=kind, ipv4_compatible=True)
    for net, rec in data.items():
        w.insert_network(netaddr.IPSet([net]), rec)
    w.to_db_file(str(path))
    os.chmod(path, 0o640)
    return path


def test_geoip_lookup_from_offline_databases(tmp_path: Path) -> None:
    pytest.importorskip("maxminddb")
    city = _mmdb(
        tmp_path / "city.mmdb",
        "DBIP-City-Lite",
        {
            "1.2.3.0/24": {
                "city": {"names": {"en": "Chennai"}},
                "country": {"iso_code": "IN", "names": {"en": "India"}},
                "subdivisions": [{"names": {"en": "Tamil Nadu"}}],
            }
        },
    )
    asn = _mmdb(
        tmp_path / "asn.mmdb",
        "DBIP-ASN-Lite",
        {"1.2.3.0/24": {"autonomous_system_number": 64500, "autonomous_system_organization": "Example Net"}},  # noqa: E501
    )
    geo = GeoIP(str(city), str(asn))
    assert geo.warnings == [] and geo.available
    hit = geo.lookup(ipaddress.ip_address("1.2.3.7"))
    assert hit["country"] == "IN" and hit["city"] == "Chennai" and hit["region"] == "Tamil Nadu"
    assert hit["asn"] == 64500 and hit["org"] == "Example Net" and hit["found"] is True
    # Both databases are named: location came from one, ASN from the other.
    assert hit["source"].startswith("DBIP-City-Lite ") and " + DBIP-ASN-Lite " in hit["source"]
    miss = geo.lookup(ipaddress.ip_address("9.9.9.9"))
    assert miss["found"] is False
    p = Profiler(ProfilerConfig(), None, geo)
    prof, _ = p.observe(alert(src="1.2.3.7"), T0)
    assert prof is not None and prof.geo["country"] == "IN"
    geo.close()


def test_geoip_refuses_unsafe_or_missing_files(tmp_path: Path) -> None:
    bad = tmp_path / "city.mmdb"
    bad.write_bytes(b"not a database")
    bad.chmod(0o666)
    geo = GeoIP(str(bad), str(tmp_path / "missing.mmdb"))
    assert not geo.available
    assert any("world-writable" in w for w in geo.warnings)
    assert any("missing.mmdb" in w for w in geo.warnings)
    bad.chmod(0o640)
    assert any("not used" in w for w in GeoIP(str(bad)).warnings)  # corrupt: refused, no crash


# ---------------------------------------------------------------- persistence


def test_store_round_trip_is_atomic_and_private(tmp_path: Path) -> None:
    p = make(tmp_path)
    p.observe(alert("syn_scan", ttls=(50, 60)), T0)
    p.handshake_verified(ATTACKER, T0 + 2)
    p.save()
    store = tmp_path / STORE_NAME
    assert stat.S_IMODE(store.stat().st_mode) == 0o640
    assert [f.name for f in tmp_path.iterdir()] == [STORE_NAME]  # no temp file left
    assert not p.dirty
    q = make(tmp_path)
    assert q.load() is None
    prof = q.profiles["10.10.10.20"]
    assert prof.scan_counts == {"syn_scan": 1} and prof.identity == "verified"
    assert prof.ttls == [50, 60] and prof.score == 30.0


def test_save_is_skipped_when_nothing_changed(tmp_path: Path) -> None:
    p = make(tmp_path)
    p.save()
    assert not (tmp_path / STORE_NAME).exists()


def test_corrupt_store_is_set_aside_not_trusted(tmp_path: Path) -> None:
    (tmp_path / STORE_NAME).write_text("{not json")
    p = make(tmp_path)
    warning = p.load()
    assert warning is not None and "moved to" in warning
    assert p.profiles == {}
    assert any(f.name.startswith(f"{STORE_NAME}.corrupt-") for f in tmp_path.iterdir())


def test_malformed_profiles_are_skipped(tmp_path: Path) -> None:
    good = make()
    prof, _ = good.observe(alert(), T0)
    assert prof is not None
    bad = prof.as_dict() | {"ip": "not-an-ip"}
    worse = prof.as_dict() | {"ttls": [999]}
    doc = {"version": 1, "profiles": [prof.as_dict(), bad, worse, "x"]}
    (tmp_path / STORE_NAME).write_text(json.dumps(doc))
    p = make(tmp_path)
    assert "skipped 3" in (p.load() or "")
    assert list(p.profiles) == ["10.10.10.20"]


def test_store_symlink_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    (tmp_path / STORE_NAME).symlink_to(target)
    p = make(tmp_path)
    assert "not loaded" in (p.load() or "")
    p.observe(alert(), T0)
    p.save()  # replaces the link itself, never writes through it
    assert target.read_text() == "{}"
    assert not (tmp_path / STORE_NAME).is_symlink()


def test_profile_from_dict_rejects_bad_types() -> None:
    p = make()
    prof, _ = p.observe(alert(), T0)
    assert prof is not None
    with pytest.raises(ValueError):
        profile_from_dict(prof.as_dict() | {"reputation": "critical"}, 50)
    with pytest.raises(ValueError):
        profile_from_dict(prof.as_dict() | {"score": float("nan")}, 50)
    with pytest.raises(ValueError):
        profile_from_dict(prof.as_dict() | {"alerts": True}, 50)


# ---------------------------------------------------------------- CLI


def test_cli_list_and_show(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = make(tmp_path)
    p.observe(alert("syn_scan", ttls=(40, 50, 60), windows=(1024,)), T0)
    p.observe(alert("dns_any_query", src="10.10.10.30"), T0)
    p.save()
    assert cli.main(["--dir", str(tmp_path), "list"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[1].startswith("10.10.10.20")  # worst first
    assert "private" in out[1] and "2 profile(s)" in out[-1]
    assert cli.main(["--dir", str(tmp_path), "show", "10.10.10.20"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["os_hint"]["confidence"] == "low"
    assert 0 < shown["threat_score"] <= 30.0
    assert cli.main(["--dir", str(tmp_path), "show", "10.9.9.9"]) == 1
