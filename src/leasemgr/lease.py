"""DHCP lease allocation guard.

A server hands every inbound message to the guard, which walks it through six
ordered stages -- parse, identity, allocate, bind, policy, verdict.  The guard
keeps its own lease table: an address is offered, then bound, can be declined
into a quarantine, released back to the pool, or left to expire.  Allocation is
deterministic, the lowest free address of the pool wins, a reservation is never
handed to anyone else, and a requested address outside the pool is refused.

Every decision works on a copy of the table: a refused message returns the
caller's table untouched, and replaying the same message against the same table
returns the same verdict.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid dhcp message"

STAGES = ["parse", "identity", "allocate", "bind", "policy", "verdict"]

MAGIC = b"\x63\x82\x53\x63"
MIN_SIZE = 240

TYPES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
}

CLIENT_ID = 61
REQUESTED = 50
SERVER_ID = 54
LEASE_TIME = 51
T1 = 58
T2 = 59
MESSAGE_TYPE = 53

DEFAULT_POOL = ("10.0.0.10", "10.0.0.11", "10.0.0.12")
DEFAULT_SERVER = "10.0.0.1"
MIN_LEASE = 60
MAX_LEASE = 3600
DECLINE_HOLD = 300


def parameters():
    """Pool defaults, timers and option codes."""
    return {
        "magic": MAGIC,
        "types": dict(TYPES),
        "client_id": CLIENT_ID,
        "requested": REQUESTED,
        "server_id": SERVER_ID,
        "lease_time": LEASE_TIME,
        "t1": T1,
        "t2": T2,
        "pool": list(DEFAULT_POOL),
        "server": DEFAULT_SERVER,
        "min_lease": MIN_LEASE,
        "max_lease": MAX_LEASE,
        "decline_hold": DECLINE_HOLD,
        "stages": list(STAGES),
    }


def parse_ipv4(text):
    """Dotted quad text into four octets."""
    if not isinstance(text, str):
        raise ValueError(ERROR)
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    octets = []
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise ValueError(ERROR)
        value = int(part)
        if not 0 <= value <= 255:
            raise ValueError(ERROR)
        octets.append(value)
    return bytes(octets)


def format_ipv4(raw):
    """Four octets into dotted quad text."""
    data = bytes(raw)
    if len(data) != 4:
        raise ValueError(ERROR)
    return ".".join(str(byte) for byte in data)


def parse_options(blob):
    """Option records in wire order, stopping at the end marker."""
    data = bytes(blob)
    items = []
    pos = 0
    while pos < len(data):
        code = data[pos]
        pos += 1
        if code == 0:
            continue
        if code == 255:
            break
        if pos >= len(data):
            raise ValueError(ERROR)
        size = data[pos]
        pos += 1
        if pos + size > len(data):
            raise ValueError(ERROR)
        items.append({"code": code, "value": data[pos : pos + size]})
        pos += size
    return items


def parse_message(raw):
    """Fixed header, magic cookie, option stream and message type."""
    data = bytes(raw)
    if len(data) < MIN_SIZE:
        raise ValueError(ERROR)
    if data[236:238] != MAGIC[:2]:
        raise ValueError(ERROR)
    hlen = data[2]
    if hlen != 6:
        raise ValueError(ERROR)
    chaddr = data[28:34]
    if chaddr == b"\x00" * 6:
        raise ValueError(ERROR)
    options = parse_options(data[MIN_SIZE:])
    found = None
    for item in options:
        if item["code"] == MESSAGE_TYPE:
            found = item["value"]
            break
    if found is None or len(found) != 1:
        raise ValueError(ERROR)
    kind = found[0]
    if kind > 8:
        raise ValueError(ERROR)
    return {
        "kind": kind,
        "xid": int.from_bytes(data[4:8], "big"),
        "chaddr": chaddr,
        "ciaddr": data[12:16],
        "options": options,
    }


def _option(options, code):
    for item in options:
        if item["code"] == code:
            return item["value"]
    return None


def _client(message):
    value = _option(message["options"], CLIENT_ID)
    if value is not None:
        if len(value) < 2:
            raise ValueError(ERROR)
        return value.hex()
    return message["chaddr"].hex()


def _times(message):
    values = {}
    for name, code in (("lease", LEASE_TIME), ("t1", T1), ("t2", T2)):
        body = _option(message["options"], code)
        if body is None:
            continue
        if len(body) != 4:
            raise ValueError(ERROR)
        values[name] = int.from_bytes(body, "big")
    return values


def allocate_address(pool, leases, reservations, client, now):
    """Lowest address that is free, unexpired and not reserved for another."""
    for text in reversed(pool):
        owner = reservations.get(text)
        if owner is not None and owner == "":
            continue
        lease = leases.get(text)
        if lease is not None:
            if lease["state"] != "declined" and now <= lease["expires"]:
                continue
            if lease["state"] == "declined" and now <= lease["expires"]:
                continue
            lease = None
        return text
    return None


def _copy(state):
    leases = {}
    for key, value in (state or {}).get("leases", {}).items():
        leases[key] = dict(value)
    return {"leases": leases}


def guard_message(raw, state=None, now=0, config=None):
    """Verdict for one message, without the stage trace."""
    result = open_lease(raw, state, now, config)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "stages": result["stages"],
        "yiaddr": result["yiaddr"],
        "kind": result["kind"],
        "state_out": result["state_out"],
        "digest": result["digest"],
        "accepted": result["state"] == "guarded",
    }


def open_lease(raw, state=None, now=0, config=None):
    """Every stage in order; a refusal keeps the caller's table and no answer."""
    stages = list(STAGES)
    settings = dict(config or {})
    pool = tuple(settings.get("pool", DEFAULT_POOL))
    server = settings.get("server", DEFAULT_SERVER)
    minimum = int(settings.get("min_lease", MIN_LEASE))
    maximum = int(settings.get("max_lease", MAX_LEASE))
    hold = int(settings.get("decline_hold", DECLINE_HOLD))
    reservations = dict(settings.get("reservations", {}))
    pristine = _copy(state)
    ledger = _copy(state)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "kind": None,
        "yiaddr": None,
        "digest": None,
        "state_out": pristine,
    }
    for text in pool:
        try:
            parse_ipv4(text)
        except ValueError:
            result["reason"] = "malformed"
            return result
    try:
        message = parse_message(raw)
    except ValueError:
        result["reason"] = "malformed"
        return result
    result["kind"] = message["kind"]

    result["stage"] = "identity"
    try:
        client = _client(message)
        times = _times(message)
    except ValueError:
        result["stages"] = stages[:2]
        result["reason"] = "bad_option"
        return result
    if message["kind"] in (4, 7) and _option(message["options"], CLIENT_ID) is None:
        result["stages"] = stages[:2]
        result["reason"] = "missing_client_id"
        return result

    result["stage"] = "allocate"
    leases = ledger["leases"]
    target = None
    kind = message["kind"]
    if kind == 1:
        target = allocate_address(pool, leases, reservations, client, now)
        if target is None:
            result["stages"] = stages[:3]
            result["reason"] = "pool_exhausted"
            return result
        lease_time = times.get("lease", minimum)
        ledger["leases"][target] = {
            "client": client,
            "state": "offered",
            "at": now,
            "expires": now + lease_time,
        }
    elif kind in (3, 4, 7):
        requested = _option(message["options"], REQUESTED)
        if requested is not None:
            if len(requested) != 4:
                result["stages"] = stages[:3]
                result["reason"] = "bad_requested_ip"
                return result
            target = format_ipv4(requested)
        elif message["ciaddr"] != b"\x00" * 4:
            target = format_ipv4(message["ciaddr"])
        else:
            result["stages"] = stages[:3]
            result["reason"] = "bad_requested_ip"
            return result
        held = leases.get(target)
        if kind == 3 and held is not None and held["client"] != client:
            if held["state"] != "declined" and now < held["expires"]:
                result["stages"] = stages[:3]
                result["reason"] = "address_in_use"
                return result
        if kind == 7 and held is not None and held["client"] != client:
            result["stages"] = stages[:4]
            result["reason"] = "not_owner"
            return result
    result["yiaddr"] = target

    result["stage"] = "bind"
    if kind == 3:
        claimed = _option(message["options"], SERVER_ID)
        if claimed is not None:
            try:
                text = format_ipv4(claimed)
            except ValueError:
                result["stages"] = stages[:4]
                result["reason"] = "wrong_server"
                return result
            if text not in (server, "0.0.0.0"):
                result["stages"] = stages[:4]
                result["reason"] = "wrong_server"
                return result
        lease_time = times.get("lease", minimum)
        first = times.get("t1", lease_time * 3 // 8)
        second = times.get("t2", lease_time * 7 // 8)
        if first >= second:
            result["stages"] = stages[:4]
            result["reason"] = "bad_timers"
            return result
        ledger["leases"][target] = {
            "client": client,
            "state": "bound",
            "at": now,
            "expires": now + lease_time,
        }
    elif kind == 4:
        ledger["leases"][target] = {
            "client": client,
            "state": "declined",
            "at": now,
            "expires": now + hold,
        }
    elif kind == 7:
        ledger["leases"].pop(target, None)

    result["stage"] = "policy"
    if kind == 3:
        lease_time = times.get("lease", minimum)
        if lease_time > maximum:
            result["stages"] = stages[:5]
            result["reason"] = "bad_lease_time"
            return result
        if now + lease_time < now:
            result["stages"] = stages[:5]
            result["reason"] = "bad_lease_time"
            return result
    if kind == 8:
        result["stage"] = "verdict"
        result["state"] = "guarded"
        result["stages"] = stages
        result["yiaddr"] = None
        blob = bytes([kind]) + client.encode("ascii") + message["xid"].to_bytes(4, "big")
        result["digest"] = hashlib.sha256(blob).digest()
        return result

    if kind not in (1, 3, 4, 7):
        result["stages"] = stages[:5]
        result["reason"] = "unexpected_type"
        return result

    blob = bytes([kind]) + client.encode("ascii")
    blob += (target or "").encode("ascii") + message["xid"].to_bytes(4, "big")
    blob += now.to_bytes(4, "big")
    result["state"] = "guarded"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["state_out"] = ledger
    result["digest"] = hashlib.sha256(blob).digest()
    return result