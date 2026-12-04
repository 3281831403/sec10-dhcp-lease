"""DHCP lease allocation guard.

A server hands every inbound message to the guard, which walks it through six
ordered stages -- parse, identity, allocate, bind, policy, verdict.  The guard
keeps its own lease table: an address is offered, then bound, can be declined
into a quarantine, released back to the pool, or left to expire.  Allocation is
deterministic, the first free address of the pool in pool order wins, a
reservation is never handed to anyone other than the reserved client, and a
requested address outside the pool is refused.

Every decision works on a copy of the table: a refused message returns the
caller's table untouched together with no answer address and no digest, and
replaying the same message against the same table returns the same verdict.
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

# Message kinds that carry a client identity option (option 61) by contract.
IDENTITY_REQUIRED_KINDS = (3, 4, 7)
# Client-to-server kinds the guard turns into a lease verdict.
LEASE_KINDS = (1, 3, 4, 7)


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
        if code == 0:  # pad option
            continue
        if code == 255:  # end marker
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
    """Fixed header, magic cookie, option stream and message type.

    Every structural violation -- short packet, incomplete/wrong magic,
    hardware address length other than six, all-zero hardware address,
    missing message-type option or a type outside the eight known kinds
    (including type zero) -- raises ValueError.
    """
    data = bytes(raw)
    if len(data) < MIN_SIZE:
        raise ValueError(ERROR)
    if data[236:240] != MAGIC:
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
    if kind not in TYPES:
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
    """Stable client identity as a hex string.

    The client identifier option wins when present; its length must be at
    least two bytes.  Otherwise the six-byte hardware address is the
    identity (used for DISCOVER/INFORM, where the option is optional).
    """
    value = _option(message["options"], CLIENT_ID)
    if value is not None:
        if len(value) < 2:
            raise ValueError(ERROR)
        return value.hex()
    return message["chaddr"].hex()


def _times(message):
    """Lease/T1/T2 option values; present options must carry exactly 4 bytes."""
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
    """First pool address (in pool order, low to high) that is usable now.

    An address is skipped when it is reserved for another client, or when it
    already holds an unexpired lease record (offered, bound or quarantined).
    Expired records may be reissued.  An address reserved for this client is
    usable by this client.  Returns None when the pool is exhausted.
    """
    for text in pool:
        owner = reservations.get(text)
        if owner is not None and owner != client:
            continue
        lease = leases.get(text)
        if lease is not None and now < lease["expires"]:
            continue
        return text
    return None


def _copy(state):
    """Independent working copy of a lease table state.

    Lease records are flat mappings; copying each record keeps every judgment
    on the copy while the caller's table (and any extra top-level metadata)
    stays untouched.
    """
    if state is None:
        return {"leases": {}}
    copied = {key: value for key, value in state.items() if key != "leases"}
    copied["leases"] = {
        key: dict(record) for key, record in (state.get("leases") or {}).items()
    }
    return copied


def _digest(kind, client, target, xid, now):
    """Deterministic summary mixing type, client, address, xid and time."""
    blob = bytes([kind]) + client.encode("ascii")
    blob += (target or "").encode("ascii")
    blob += xid.to_bytes(4, "big") + now.to_bytes(4, "big")
    return hashlib.sha256(blob).digest()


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
    full_stages = list(STAGES)
    settings = dict(config or {})
    pool = tuple(settings.get("pool") or DEFAULT_POOL)
    server = settings.get("server") or DEFAULT_SERVER
    minimum = int(settings.get("min_lease", MIN_LEASE))
    maximum = int(settings.get("max_lease", MAX_LEASE))
    hold = int(settings.get("decline_hold", DECLINE_HOLD))
    reservations = dict(settings.get("reservations") or {})

    # Two independent copies: pristine is handed back on rejection, ledger is
    # the working table that successful transitions are applied to.
    pristine = _copy(state)
    ledger = _copy(state)
    leases = ledger["leases"]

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

    def reject(stage_index, reason):
        """Fill the terminal rejection fields for the stage at STAGES[index]."""
        result["stage"] = STAGES[stage_index - 1]
        result["stages"] = full_stages[:stage_index]
        result["reason"] = reason
        return result

    # Configuration is trusted but every pool entry must be a valid address.
    for text in pool:
        try:
            parse_ipv4(text)
        except ValueError:
            return reject(1, "malformed")

    # ---- Stage 1: parse -------------------------------------------------
    try:
        message = parse_message(raw)
    except ValueError:
        return reject(1, "malformed")
    kind = message["kind"]
    xid = message["xid"]
    result["kind"] = kind

    # ---- Stage 2: identity ---------------------------------------------
    result["stage"] = "identity"
    try:
        client = _client(message)
        times = _times(message)
    except ValueError:
        return reject(2, "bad_option")
    if kind in IDENTITY_REQUIRED_KINDS and _option(message["options"], CLIENT_ID) is None:
        return reject(2, "missing_client_id")

    # ---- Stage 3: allocate / request address resolution ---------------
    result["stage"] = "allocate"
    target = None

    if kind == 1:  # DISCOVER: pick the first usable pool address
        target = allocate_address(pool, leases, reservations, client, now)
        if target is None:
            return reject(3, "pool_exhausted")
        lease_time = times.get("lease", minimum)
        leases[target] = {
            "client": client,
            "state": "offered",
            "at": now,
            "expires": now + lease_time,
        }
    elif kind in (3, 4, 7):  # REQUEST / DECLINE / RELEASE
        requested = _option(message["options"], REQUESTED)
        if requested is not None:
            if len(requested) != 4:
                return reject(3, "bad_requested_ip")
            target = format_ipv4(requested)
        elif message["ciaddr"] != b"\x00" * 4:
            # Default fallback: the client's current address.
            target = format_ipv4(message["ciaddr"])
        else:
            return reject(3, "bad_requested_ip")

        if target not in pool:
            return reject(3, "bad_requested_ip")

        held = leases.get(target)
        if kind == 3 and held is not None and held["client"] != client:
            if now < held["expires"]:
                return reject(3, "address_in_use")
        if kind == 7 and (held is None or held["client"] != client):
            # Only the lease holder may release; no record means no holder.
            return reject(3, "not_owner")

    # ---- Stage 4: bind (server identity and timer ordering) -----------
    result["stage"] = "bind"
    if kind == 3:
        claimed = _option(message["options"], SERVER_ID)
        if claimed is not None:
            try:
                server_text = format_ipv4(claimed)
            except ValueError:
                return reject(4, "wrong_server")
            # The server identifier must be this server's address; an all-zero
            # address is never a valid identifier.
            if server_text == "0.0.0.0" or server_text != server:
                return reject(4, "wrong_server")

        lease_time = times.get("lease", minimum)
        t1 = times.get("t1", lease_time * 3 // 8)
        t2 = times.get("t2", lease_time * 7 // 8)
        # Strict chain: renewal T1 < rebinding T2 < lease time.
        if t1 >= t2 or t2 >= lease_time:
            return reject(4, "bad_timers")

        leases[target] = {
            "client": client,
            "state": "bound",
            "at": now,
            "expires": now + lease_time,
        }
    elif kind == 4:  # DECLINE: quarantine the address for the hold period
        leases[target] = {
            "client": client,
            "state": "declined",
            "at": now,
            "expires": now + hold,
        }
    elif kind == 7:  # RELEASE: return the address to the pool
        leases.pop(target, None)

    # ---- Stage 5: policy (lease time bounds) ---------------------------
    result["stage"] = "policy"
    if kind == 3:
        lease_time = times.get("lease", minimum)
        if lease_time < minimum or lease_time > maximum:
            return reject(5, "bad_lease_time")
        if now + lease_time < now:  # defensive overflow guard
            return reject(5, "bad_lease_time")

    # INFORM is accepted without an address lease.
    if kind == 8:
        result["stage"] = "verdict"
        result["state"] = "guarded"
        result["stages"] = full_stages
        result["yiaddr"] = None
        result["digest"] = _digest(kind, client, None, xid, now)
        return result

    # Only the five client-to-server kinds above reach a lease verdict; the
    # other parseable types (OFFER/ACK/NAK) are not inbound lease messages.
    if kind not in LEASE_KINDS:
        return reject(5, "unexpected_type")

    # ---- Stage 6: verdict ----------------------------------------------
    result["state"] = "guarded"
    result["stage"] = "verdict"
    result["stages"] = full_stages
    result["state_out"] = ledger
    result["yiaddr"] = target
    result["digest"] = _digest(kind, client, target, xid, now)
    return result
