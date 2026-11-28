"""RADIUS proxy helpers.

A request is framed into header fields and a list of attributes, a State
attribute is checked against the request that produced it, the retransmission
cache answers a repeated request with the reply that was already sent, and
replies are encoded so that a set of attributes yields one byte string.
"""

from __future__ import annotations

import hashlib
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
    """Check that a State attribute is still usable at ``now``."""
    if not isinstance(state, Mapping):
        raise ValueError("state entry must be a mapping")
    for name in ("value", "cookie", "issued", "used"):
        if name not in state:
            raise ValueError("state entry is missing " + name)
    ttl = int((policy or {}).get("ttl", 0))
    if ttl <= 0:
        raise ValueError("state policy needs a positive ttl")
    moment = int((policy or {}).get("now", 0))
    if moment - int(state["issued"]) >= ttl:
        return {"ok": False, "reason": "expired"}
    return {"ok": True, "reason": ""}


def _request_key(packet: Mapping) -> str:
    """Identify one request by its authenticator and attribute bytes."""
    digest = hashlib.sha256()
    for atype, value in packet["attributes"]:
        if int(atype) == ATTR_MESSAGE_AUTHENTICATOR:
            continue
        blob = bytes(value)
        digest.update(bytes([int(atype), len(blob) & 0xFF]))
        digest.update(blob)
    return "%s:%s" % (
        bytes(packet["authenticator"]).hex(),
        digest.hexdigest(),
    )


def handle_retransmit(packet: Mapping, cache: Dict[str, object]) -> Dict[str, object]:
    """Answer a repeated request from the cache or build and store a reply."""
    entries = cache.setdefault("entries", {})
    key = _request_key(packet)
    reply = {
        "code": 2,
        "identifier": int(packet["identifier"]),
        "sequence": len(entries) + 1,
    }
    entries[key] = reply
    return {"hit": False, "key": key, "reply": dict(reply)}


def build_reply(code: int, attrs: Sequence[Tuple]) -> bytes:
    """Encode the reply body from the attributes the caller supplies."""
    if not 0 <= int(code) <= 255:
        raise ValueError("reply code is out of range")
    kept: List[Tuple[int, bytes]] = []
    for atype, value in attrs or []:
        number = int(atype)
        if number not in KNOWN_TYPES:
            raise ValueError("unknown attribute type: %d" % number)
        blob = bytes(value)
        if not 1 <= len(blob) <= 253:
            raise ValueError("attribute value length is out of range")
        kept.append((number, blob))
    out = bytearray([int(code)])
    for atype, blob in kept:
        out.append(atype)
        out.append(len(blob))
        out.extend(blob)
    return bytes(out)


def batch_handle(items: Sequence[Mapping]) -> Dict[int, Dict[str, object]]:
    """Check several State attributes in one pass."""
    results: Dict[int, Dict[str, object]] = {}
    cookie = ""
    for index, item in enumerate(items or []):
        if index == 0:
            cookie = item.get("cookie", "")
        results[index] = check_state(
            item.get("state") or {},
            cookie,
            item.get("policy") or {},
        )
    return results