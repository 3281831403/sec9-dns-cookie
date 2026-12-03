"""DNS cookie guard.

A resolver hands one COOKIE option to the guard together with the client
address, the server secret and the current time.  The guard walks six ordered
stages -- parse, client, version, stamp, mac, verdict -- and stops at the first
refusal.

Option value: eight bytes of client cookie, then either nothing or a server
cookie of sixteen, twenty four or thirty two bytes.  A server cookie is one
version byte, four bytes of big endian stamp and the rest is the message
authentication code.  The mac covers secret, client cookie, client address and
the five byte head.  A server cookie may be used once: the caller passes a state
mapping, a cookie already recorded there is a replay, and a cookie that fails
any check is never recorded.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid cookie option"

CODE = 10
CLIENT_LEN = 8
SIZES = (16, 24, 32)
WINDOW = 3600
SKEW = 300
VERSIONS = (1, 2, 3)

STAGES = ["parse", "client", "version", "stamp", "mac", "verdict"]


def parameters():
    """Shape of the option and the time window."""
    return {
        "code": CODE,
        "client_len": CLIENT_LEN,
        "sizes": list(SIZES),
        "window": WINDOW,
        "skew": SKEW,
        "versions": list(VERSIONS),
        "stages": list(STAGES),
    }


def _addr(text):
    """Dotted quad as bytes, refusing bad widths and leading zeros."""
    if not isinstance(text, str):
        raise ValueError(ERROR)
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
        if int(part) > 255:
            raise ValueError(ERROR)
    return text.encode("ascii")


def parse_option(value):
    """Split one COOKIE option value into client and server parts."""
    data = bytes(value)
    if len(data) != CLIENT_LEN and len(data) - CLIENT_LEN not in (16, 24, 32, 40):
        raise ValueError(ERROR)
    return {"client": data[:CLIENT_LEN], "server": data[CLIENT_LEN:], "length": len(data)}


def encode_option(client, server=b""):
    """One COOKIE option, header included."""
    body = bytes(client) + bytes(server)
    parse_option(body)
    return CODE.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def client_cookie(address, secret):
    """Eight byte client cookie bound to the client address."""
    blob = b"cc|" + bytes(secret) + b"|" + _addr(address)
    return hashlib.sha256(blob).digest()[:CLIENT_LEN]


def _mac(secret, client, address, head, size):
    blob = (
        b"cookie|"
        + bytes(secret)
        + b"|"
        + bytes(client)
        + b"|"
        + bytes(head)
    )
    return hashlib.sha256(blob).digest()[:size]


def server_cookie(client, address, secret, version=1, stamp=0, size=16):
    """Server cookie of the requested width."""
    if size not in SIZES:
        raise ValueError(ERROR)
    if version not in VERSIONS:
        raise ValueError(ERROR)
    if not isinstance(stamp, int) or stamp < 0 or stamp > 0xFFFFFFFF:
        raise ValueError(ERROR)
    head = bytes([version]) + int(stamp).to_bytes(4, "big")
    return head + _mac(secret, bytes(client), address, head, 11)


def cookie_digest(client, server, address):
    """Seal client cookie, server cookie and the address together."""
    blob = bytes(client) + b"|" + bytes(server)
    return hashlib.sha256(blob).digest()


def refresh_cookie(value, address, secret, now):
    """A fresh server cookie when the presented one is past half the window."""
    parts = parse_option(value)
    server = parts["server"]
    if len(server) < 5:
        return None
    stamp = int.from_bytes(server[1:5], "big")
    if stamp > now - WINDOW // 2:
        return server_cookie(parts["client"], address, secret, server[0], now)
    return None


def verify_cookie(value, address, secret, now, state=None):
    """Verdict for one option, without the stage trace."""
    result = open_cookie_session(value, address, secret, now, state)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "stamp": result["stamp"],
        "refresh": result["refresh"],
        "digest": result["digest"],
    }


def open_cookie_session(value, address, secret, now, state=None):
    """Every stage in order; a refusal keeps only the stages it reached."""
    stages = list(STAGES)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "stamp": None,
        "refresh": False,
        "digest": None,
    }
    try:
        parts = parse_option(value)
    except ValueError:
        result["reason"] = "bad_option"
        return result
    client = parts["client"]
    server = parts["server"]

    result["stage"] = "client"
    if client[:4] != client_cookie(address, secret)[:4]:
        result["stages"] = stages[:2]
        result["reason"] = "client_mismatch"
        return result

    result["stage"] = "version"
    if not server:
        result["stages"] = stages[:3]
        result["reason"] = "no_server_cookie"
        return result
    if server[0] not in VERSIONS:
        result["stages"] = stages[:3]
        result["reason"] = "bad_version"
        return result

    result["stage"] = "stamp"
    stamp = int.from_bytes(server[1:5], "big")
    result["stamp"] = stamp
    if stamp < now - WINDOW:
        result["stages"] = stages[:4]
        result["reason"] = "stale"
        return result
    if stamp > now:
        result["stages"] = stages[:4]
        result["reason"] = "future"
        return result

    result["stage"] = "mac"
    head = server[:5]
    expected = _mac(secret, client, address, head, len(server) - 5)
    if state is not None:
        state.setdefault("seen", set()).add(server)
    if not hmac.compare_digest(server[5:], expected):
        result["stages"] = stages[:5]
        result["reason"] = "bad_mac"
        return result

    result["stage"] = "verdict"
    if state is not None and client in state.get("seen", ()):
        result["stages"] = stages[:6]
        result["reason"] = "replayed"
        return result
    if state is not None:
        state.setdefault("seen", set()).add(server)
    result["state"] = "valid"
    result["stages"] = stages
    result["refresh"] = stamp < now - WINDOW // 2
    result["digest"] = cookie_digest(client, server, address)
    return result