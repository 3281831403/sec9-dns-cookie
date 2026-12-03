"""Public smoke tests for the DNS cookie guard."""

from __future__ import annotations

import pytest

from dnscookie import (
    CLIENT_LEN,
    CODE,
    SIZES,
    SKEW,
    STAGES,
    VERSIONS,
    WINDOW,
    client_cookie,
    cookie_digest,
    encode_option,
    open_cookie_session,
    parameters,
    parse_option,
    refresh_cookie,
    server_cookie,
    verify_cookie,
)

SECRET = b"cookie-secret"
ADDR = "10.0.0.7"
OTHER = "10.0.0.8"
NOW = 1700000000


def option(address=ADDR, stamp=NOW, version=1, size=16, secret=SECRET):
    client = client_cookie(address, secret)
    return client + server_cookie(client, address, secret, version, stamp, size)


def test_option_widths_and_client_binding() -> None:
    with pytest.raises(ValueError):
        parse_option(b"\x00" * 48)
    for size in (16, 24, 32):
        body = option(size=size)
        assert parse_option(body)["length"] == CLIENT_LEN + size
    only_client = client_cookie(ADDR, SECRET)
    assert parse_option(only_client)["server"] == b""
    fresh = client_cookie(ADDR, SECRET)
    tampered = fresh[:4] + bytes([fresh[4] ^ 0xFF]) + fresh[5:]
    mixed = tampered + server_cookie(tampered, ADDR, SECRET, 1, NOW)
    verdict = verify_cookie(mixed, ADDR, SECRET, NOW)
    assert (verdict["stage"], verdict["reason"]) == ("client", "client_mismatch")


def test_version_table_and_clock_skew() -> None:
    client = client_cookie(ADDR, SECRET)
    with pytest.raises(ValueError):
        server_cookie(client, ADDR, SECRET, 3, NOW)
    assert verify_cookie(option(stamp=NOW + 10), ADDR, SECRET, NOW)["state"] == "valid"
    assert verify_cookie(option(stamp=NOW + SKEW), ADDR, SECRET, NOW)["state"] == "valid"
    late = verify_cookie(option(stamp=NOW + SKEW + 1), ADDR, SECRET, NOW)
    assert (late["stage"], late["reason"]) == ("stamp", "future")


def test_server_cookie_width_and_address_binding() -> None:
    assert len(option(size=24)) == CLIENT_LEN + 24
    assert len(option(size=32)) == CLIENT_LEN + 32
    assert verify_cookie(option(size=24), ADDR, SECRET, NOW)["state"] == "valid"
    client = client_cookie(OTHER, SECRET)
    bound = client + server_cookie(client, ADDR, SECRET, 1, NOW)
    verdict = verify_cookie(bound, OTHER, SECRET, NOW)
    assert (verdict["stage"], verdict["reason"]) == ("mac", "bad_mac")


def test_replay_and_failed_attempt_rollback() -> None:
    state = {}
    first = verify_cookie(option(), ADDR, SECRET, NOW, state)
    assert first["state"] == "valid"
    second = verify_cookie(option(), ADDR, SECRET, NOW, state)
    assert (second["stage"], second["reason"]) == ("verdict", "replayed")
    clean = {}
    broken = bytearray(option())
    broken[-1] ^= 0xFF
    assert verify_cookie(bytes(broken), ADDR, SECRET, NOW, clean)["reason"] == "bad_mac"
    assert clean.get("seen", set()) == set()


def test_refresh_window_and_digest_binding() -> None:
    assert refresh_cookie(option(), ADDR, SECRET, NOW) is None
    stale = option(stamp=NOW - WINDOW // 2 - 100)
    renewed = refresh_cookie(stale, ADDR, SECRET, NOW)
    assert renewed is not None and len(renewed) == 16
    assert renewed[1:5] == NOW.to_bytes(4, "big")
    client = client_cookie(ADDR, SECRET)
    server = server_cookie(client, ADDR, SECRET, 1, NOW)
    assert cookie_digest(client, server, ADDR) != cookie_digest(client, server, OTHER)
    session = open_cookie_session(option(), ADDR, SECRET, NOW)
    assert session["stages"] == STAGES
    assert parameters()["code"] == CODE == 10 and SIZES == (16, 24, 32)
    assert VERSIONS == (1, 2) and encode_option(client, server)[:2] == b"\x00\x0a"