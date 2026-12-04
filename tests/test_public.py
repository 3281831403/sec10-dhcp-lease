"""Public smoke tests for the DHCP lease guard."""

from __future__ import annotations

import pytest

from leasemgr import (
    CLIENT_ID,
    DECLINE_HOLD,
    LEASE_TIME,
    MAGIC,
    MAX_LEASE,
    MIN_LEASE,
    REQUESTED,
    SERVER_ID,
    STAGES,
    T1,
    T2,
    TYPES,
    allocate_address,
    format_ipv4,
    guard_message,
    open_lease,
    parameters,
    parse_ipv4,
    parse_message,
    parse_options,
)

MAC = b"\x02\x00\x00\x00\x00\x01"
OTHER = b"\x02\x00\x00\x00\x00\x02"
CLIENT = b"\x01\x01\x02\x03\x04\x05\x06"
SERVER = b"10.0.0.1"
CONFIG = {"server": "10.0.0.1", "pool": ["10.0.0.10", "10.0.0.11", "10.0.0.12"]}


def opt(code, value):
    return bytes([code, len(value)]) + value


def dhcp(kind, options=b"", xid=1, ciaddr=b"\x00" * 4):
    head = bytes([1, 1, 6, 0]) + xid.to_bytes(4, "big") + b"\x00" * 4 + ciaddr
    head += b"\x00" * 4 + b"\x00" * 4 + b"\x00" * 4
    head += MAC + b"\x00" * 10
    head += b"\x00" * 64 + b"\x00" * 128
    assert len(head) == 236
    return head + MAGIC + bytes([53, 1, kind]) + options + b"\xff"


def discover(xid=1, extra=b""):
    return dhcp(1, opt(CLIENT_ID, CLIENT) + extra, xid)


def request(ip="10.0.0.10", xid=2, extra=b"", client=CLIENT, server="10.0.0.1"):
    return dhcp(3, opt(CLIENT_ID, client) + opt(REQUESTED, parse_ipv4(ip)) + opt(SERVER_ID, parse_ipv4(server)) + extra, xid)


def test_header_cookie_and_message_type() -> None:
    with pytest.raises(ValueError):
        parse_message(dhcp(1)[:239])
    broken = dhcp(1)[:236] + b"\x63\x82\x00\x00" + dhcp(1)[240:]
    with pytest.raises(ValueError):
        parse_message(broken)
    with pytest.raises(ValueError):
        parse_message(dhcp(1)[:236] + MAGIC)
    assert parse_message(dhcp(1))["kind"] == 1
    zero = dhcp(1)
    zero = zero[:242] + b"\x00" + zero[243:]
    with pytest.raises(ValueError):
        parse_message(zero)
    assert TYPES[1] == "DISCOVER" and parameters()["magic"] == MAGIC


def test_client_identity_is_required() -> None:
    assert guard_message(discover(), None, 0, CONFIG)["state"] == "guarded"
    bare = dhcp(3, opt(REQUESTED, parse_ipv4("10.0.0.10")) + opt(SERVER_ID, parse_ipv4("10.0.0.1")))
    verdict = guard_message(bare, None, 0, CONFIG)
    assert (verdict["stage"], verdict["reason"]) == ("identity", "missing_client_id")
    empty = dhcp(1, b"")
    empty = empty[:239] + empty[239:]
    assert parse_message(discover())["chaddr"] == MAC
    assert allocate_address(("10.0.0.10",), {}, {}, "aa", 0) == "10.0.0.10"


def test_allocation_is_lowest_free() -> None:
    first = guard_message(discover(), None, 0, CONFIG)
    assert first["yiaddr"] == "10.0.0.10"
    second = guard_message(discover(xid=3), first["state_out"], 1, CONFIG)
    assert second["yiaddr"] == "10.0.0.11"
    reserved = {"server": "10.0.0.1", "pool": ["10.0.0.10"], "reservations": {"10.0.0.10": "ff"}}
    assert guard_message(discover(), None, 0, reserved)["reason"] == "pool_exhausted"
    assert guard_message(discover(), None, 0, {**CONFIG, "reservations": {"10.0.0.10": CLIENT.hex()}})["yiaddr"] == "10.0.0.10"
    assert first["state_out"]["leases"]["10.0.0.10"]["state"] == "offered"


def test_request_binding_and_server_check() -> None:
    offered = guard_message(discover(), None, 0, CONFIG)["state_out"]
    bound = guard_message(request(), offered, 5, CONFIG)
    assert bound["state"] == "guarded"
    assert bound["state_out"]["leases"]["10.0.0.10"]["state"] == "bound"
    wrong = guard_message(request(server="10.0.0.99"), None, 5, CONFIG)
    assert (wrong["stage"], wrong["reason"]) == ("bind", "wrong_server")
    outside = guard_message(request(ip="10.0.0.99"), None, 5, CONFIG)
    assert (outside["stage"], outside["reason"]) == ("allocate", "bad_requested_ip")
    taken = guard_message(request(), offered, 5, {**CONFIG, "reservations": {"10.0.0.10": "ff"}})
    assert taken["state"] == "guarded"
    assert format_ipv4(parse_ipv4("10.0.0.10")) == "10.0.0.10"


def test_lease_timers_and_digest() -> None:
    short = guard_message(request(extra=opt(LEASE_TIME, (10).to_bytes(4, "big"))), None, 5, CONFIG)
    assert (short["stage"], short["reason"]) == ("policy", "bad_lease_time")
    long = guard_message(request(extra=opt(LEASE_TIME, (MAX_LEASE + 1).to_bytes(4, "big"))), None, 5, CONFIG)
    assert long["reason"] == "bad_lease_time"
    loose = guard_message(request(extra=opt(T1, (100).to_bytes(4, "big")) + opt(T2, (900).to_bytes(4, "big")) + opt(LEASE_TIME, (600).to_bytes(4, "big"))), None, 5, CONFIG)
    assert (loose["stage"], loose["reason"]) == ("bind", "bad_timers")
    left = open_lease(discover(xid=7), None, 0, CONFIG)
    right = open_lease(discover(xid=8), None, 0, CONFIG)
    assert left["digest"] != right["digest"]
    assert left["stages"] == STAGES
    assert open_lease(discover(xid=7), None, 0, CONFIG)["digest"] == left["digest"]
    assert guard_message(request(ip="10.0.0.99"), None, 5, CONFIG)["digest"] is None
    assert DECLINE_HOLD == parameters()["decline_hold"] and MIN_LEASE == 60