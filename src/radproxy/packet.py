"""RADIUS proxy helpers.

A request is framed into header fields and a list of attributes, a State
attribute is checked against the request that produced it, the retransmission
cache answers a repeated request with the reply that was already sent, and
replies are encoded so that a set of attributes yields one byte string.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from typing import Dict, List, Sequence, Tuple

HEADER_LEN = 20
MAX_PACKET = 4096
ATTR_HEADER_LEN = 2
ATTR_MESSAGE_AUTHENTICATOR = 80
KNOWN_TYPES = frozenset(list(range(1, 40)) + [60, 61, 62, 79, 80])


def parse_packet(data: bytes) -> Dict[str, object]:
    """Split a RADIUS packet into header fields and raw attributes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("packet must be bytes-like")
    raw = bytes(data)
    if len(raw) < HEADER_LEN:
        raise ValueError("packet is shorter than the header")
    code = raw[0]
    identifier = raw[1]
    length = int.from_bytes(raw[2:4], "big")
    authenticator = raw[4:20]
    if length != len(raw):
        raise ValueError("declared length does not match the packet size")
    if not HEADER_LEN <= length <= MAX_PACKET:
        raise ValueError("declared length is out of range")
    attributes: List[Tuple[int, bytes]] = []
    offset = HEADER_LEN
    while offset < len(raw):
        if offset + ATTR_HEADER_LEN > len(raw):
            raise ValueError("attribute header is truncated")
        atype = raw[offset]
        alen = raw[offset + 1]
        if alen < ATTR_HEADER_LEN:
            raise ValueError("attribute length is shorter than its own header")
        if offset + alen > len(raw):
            raise ValueError("attribute value is truncated")
        attributes.append((atype, raw[offset + ATTR_HEADER_LEN : offset + alen]))
        offset += alen
    return {
        "code": code,
        "identifier": identifier,
        "length": length,
        "authenticator": authenticator,
        "attributes": attributes,
    }


def check_state(state: Mapping, cookie: str, policy: Mapping) -> Dict[str, object]:
    """Check that a State attribute is still usable at ``now``.

    The checks run in a fixed order: cookie binding first, then single use,
    then freshness. A business rejection is returned as a result, never raised.
    """
    if not isinstance(state, Mapping):
        raise ValueError("state entry must be a mapping")
    for name in ("value", "cookie", "issued", "used"):
        if name not in state:
            raise ValueError("state entry is missing " + name)
    settings = policy or {}
    ttl = int(settings.get("ttl", 0))
    if ttl <= 0:
        raise ValueError("state policy needs a positive ttl")
    moment = int(settings.get("now", 0))

    if state["cookie"] != cookie:
        return {"ok": False, "reason": "unbound"}
    if state["used"]:
        return {"ok": False, "reason": "replayed"}
    if moment - int(state["issued"]) > ttl:
        return {"ok": False, "reason": "expired"}
    return {"ok": True, "reason": ""}


def _encode_attributes(attributes: Sequence[Tuple[int, bytes]]) -> bytes:
    """Serialize attributes back into type/length/value bytes."""
    chunks = []
    for atype, value in attributes:
        blob = bytes(value)
        chunks.append(bytes([int(atype), ATTR_HEADER_LEN + len(blob)]))
        chunks.append(blob)
    return b"".join(chunks)


def _rebuild_raw(packet: Mapping) -> bytes:
    """Reconstruct the exact wire bytes of a parsed packet."""
    body = _encode_attributes(packet["attributes"])
    header = (
        bytes([int(packet["code"]), int(packet["identifier"])])
        + (HEADER_LEN + len(body)).to_bytes(2, "big")
        + bytes(packet["authenticator"])
    )
    return header + body


def _verify_message_authenticator(packet: Mapping, secret: bytes) -> None:
    """Validate the HMAC-MD5 Message-Authenticator over the whole packet.

    The attribute value is replaced by same-length zero bytes before the
    digest is computed. A missing or non-matching attribute is a ValueError,
    and callers must not touch the cache entries when that happens.
    """
    raw = _rebuild_raw(packet)
    ma_offsets: List[int] = []
    offset = HEADER_LEN
    for atype, value in packet["attributes"]:
        if int(atype) == ATTR_MESSAGE_AUTHENTICATOR:
            ma_offsets.append(offset)
        offset += ATTR_HEADER_LEN + len(bytes(value))
    if not ma_offsets:
        raise ValueError(
            "packet is missing the Message-Authenticator attribute"
        )
    if len(ma_offsets) > 1:
        raise ValueError(
            "packet carries multiple Message-Authenticator attributes"
        )

    ma_offset = ma_offsets[0]
    ma_length = raw[ma_offset + 1]
    value_start = ma_offset + ATTR_HEADER_LEN
    value_end = ma_offset + ma_length
    zeroed = raw[:value_start] + b"\x00" * (value_end - value_start) + raw[value_end:]
    expected = hmac.new(bytes(secret), zeroed, hashlib.md5).digest()
    actual = raw[value_start:value_end]
    if not hmac.compare_digest(actual, expected):
        raise ValueError(
            "Message-Authenticator does not match the shared secret"
        )


def _request_key(packet: Mapping) -> bytes:
    """Identify one request by identifier, authenticator and attributes.

    The Message-Authenticator attribute itself is excluded so that the key
    describes the request rather than its integrity wrapper.
    """
    attribute_bytes = b"".join(
        bytes([int(atype), ATTR_HEADER_LEN + len(bytes(value))]) + bytes(value)
        for atype, value in packet["attributes"]
        if int(atype) != ATTR_MESSAGE_AUTHENTICATOR
    )
    return (
        bytes([int(packet["identifier"])])
        + bytes(packet["authenticator"])
        + attribute_bytes
    )


def handle_retransmit(packet: Mapping, cache: Dict[str, object]) -> Dict[str, object]:
    """Answer a repeated request from the cache or build and store a reply.

    The HMAC-MD5 check runs before any cache entry is read or written. A cache
    hit returns the stored reply untouched; a miss stores a fresh reply whose
    sequence is the entry count before the write plus one.
    """
    secret = cache["secret"]
    _verify_message_authenticator(packet, secret)

    entries = cache["entries"]
    key = _request_key(packet)
    if key in entries:
        return {"hit": True, "key": key, "reply": entries[key]}

    reply = {
        "code": 2,
        "identifier": int(packet["identifier"]),
        "sequence": len(entries) + 1,
    }
    entries[key] = reply
    return {"hit": False, "key": key, "reply": reply}


def build_reply(code: int, attrs: Sequence[Tuple]) -> bytes:
    """Encode the reply body from the attributes the caller supplies.

    Unknown attribute types are silently skipped. The kept attributes are
    sorted by type and then by value bytes, so the output is independent of
    the order in which the caller supplied them.
    """
    if not 0 <= int(code) <= 255:
        raise ValueError("reply code is out of range")
    kept: List[Tuple[int, bytes]] = []
    for atype, value in attrs or []:
        number = int(atype)
        if number not in KNOWN_TYPES:
            continue
        blob = bytes(value)
        if not 1 <= len(blob) <= 253:
            raise ValueError("attribute value length is out of range")
        kept.append((number, blob))
    kept.sort()
    out = bytearray([int(code)])
    for atype, blob in kept:
        out.append(atype)
        out.append(ATTR_HEADER_LEN + len(blob))
        out.extend(blob)
    return bytes(out)


def batch_handle(items: Sequence[Mapping]) -> Dict[int, Dict[str, object]]:
    """Check several State attributes in one pass.

    Every item carries its own cookie; one item's context never leaks into
    another item's check.
    """
    results: Dict[int, Dict[str, object]] = {}
    for index, item in enumerate(items or []):
        results[index] = check_state(
            item.get("state") or {},
            item.get("cookie", ""),
            item.get("policy") or {},
        )
    return results
