"""Public smoke tests for the RADIUS proxy helpers."""

from __future__ import annotations

import hashlib
import hmac

from radproxy import build_reply, check_state, handle_retransmit, parse_packet

SECRET = b"s3cr3t"


def make_packet(code: int, identifier: int, attrs: list) -> bytes:
    """Build a RADIUS request carrying a valid Message-Authenticator."""
    body = bytearray()
    for atype, value in attrs:
        body.append(atype)
        body.append(2 + len(value))
        body.extend(value)
    body.append(80)
    body.append(18)
    body.extend(bytes(16))
    header = bytes([code, identifier]) + (20 + len(body)).to_bytes(2, "big") + bytes(16)
    raw = header + bytes(body)
    digest = hmac.new(SECRET, raw, hashlib.md5).digest()
    start = 20 + len(body) - 16
    return raw[:start] + digest + raw[start + 16 :]


def test_state_bound_to_another_request_is_rejected() -> None:
    state = {"value": "s1", "cookie": "aa", "issued": 100, "used": False}
    assert check_state(state, "bb", {"ttl": 60, "now": 120}) == {
        "ok": False,
        "reason": "unbound",
    }


def test_spent_state_cannot_be_used_again() -> None:
    state = {"value": "s1", "cookie": "aa", "issued": 100, "used": True}
    assert check_state(state, "aa", {"ttl": 60, "now": 120}) == {
        "ok": False,
        "reason": "replayed",
    }


def test_retransmission_reuses_the_reply_already_sent() -> None:
    packet = parse_packet(make_packet(1, 1, [(1, b"bob")]))
    cache = {"secret": SECRET, "entries": {}}
    first = handle_retransmit(packet, cache)
    second = handle_retransmit(packet, cache)
    assert second["hit"] is True
    assert second["reply"] == first["reply"]


def test_reply_attribute_length_includes_its_own_header() -> None:
    assert build_reply(2, [(1, b"ab")]) == b"\x02\x01\x04ab"


def test_state_is_still_fresh_exactly_on_the_ttl_boundary() -> None:
    state = {"value": "s1", "cookie": "aa", "issued": 100, "used": False}
    assert check_state(state, "aa", {"ttl": 60, "now": 160})["ok"] is True