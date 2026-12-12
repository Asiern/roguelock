"""Offline tests of the protocol implementation (no hardware)."""

import threading

import pytest
from cryptography.exceptions import InvalidTag

from roguelock_hil.channels import AeadClient, AeadServer, HandshakeError, ReplayError
from roguelock_hil.constants import DEV_PSK, DEV_USER_ID, DEV_USER_KEY, MsgType
from roguelock_hil.control import Control, ControlError
from roguelock_hil.fragment import FragmentError, Reassembler, fragment
from roguelock_hil.messages import Message, actuation_proof


def test_soft_reset_starts_new_event_epoch():
    control = Control.__new__(Control)
    control._cond = threading.Condition()
    control.events = [{"evt": "connect"}]
    control._epoch = 0

    def reset(cmd, timeout):
        assert cmd == "reset"
        control.events.append({"evt": "boot"})

    control.call = reset
    assert control.soft_reset()["evt"] == "boot"
    with pytest.raises(ControlError, match="timeout waiting"):
        control.wait_event("connect", timeout=0)


@pytest.mark.parametrize("size", [0, 1, 19, 20, 21, 200, 1024])
@pytest.mark.parametrize("max_fragment", [20, 64, 244])
def test_fragment_roundtrip(size, max_fragment):
    msg = bytes(i & 0xFF for i in range(size))
    frags = fragment(msg, max_fragment)
    assert all(len(f) <= max_fragment for f in frags)
    r = Reassembler(1024)
    results = [r.feed(f) for f in frags]
    assert results[:-1] == [None] * (len(frags) - 1)
    assert results[-1] == msg


def test_reassembler_rejects_out_of_order_and_oversize():
    frags = fragment(bytes(100), 20)
    r = Reassembler(1024)
    r.feed(frags[0])
    with pytest.raises(FragmentError):
        r.feed(frags[2])
    with pytest.raises(FragmentError):
        Reassembler(50).feed(b"\x80" + bytes(60))


def test_message_roundtrip():
    m = Message(MsgType.UNLOCK, 0x1234, b"\x00\x01abc")
    raw = m.encode()
    assert raw[:6] == bytes([1, 0x10, 0x12, 0x34, 0x00, 0x05])
    assert Message.decode(raw) == m
    with pytest.raises(ValueError):
        Message.decode(raw + b"x")


def test_actuation_proof_binds_all_fields():
    ch = bytes(16)
    base = actuation_proof(DEV_USER_KEY, ch, MsgType.UNLOCK, 1, DEV_USER_ID)
    assert base != actuation_proof(DEV_USER_KEY, ch, MsgType.LOCK, 1, DEV_USER_ID)
    assert base != actuation_proof(DEV_USER_KEY, ch, MsgType.UNLOCK, 2, DEV_USER_ID)
    assert base != actuation_proof(DEV_USER_KEY, ch, MsgType.UNLOCK, 1, 2)
    assert base != actuation_proof(DEV_USER_KEY, b"\x01" * 16, MsgType.UNLOCK, 1, DEV_USER_ID)


def _handshake(client_psk=DEV_PSK, server_psk=DEV_PSK):
    client, server = AeadClient(client_psk), AeadServer(server_psk)
    (server_hello,), _ = server.on_record(client.client_hello())
    finished = client.on_server_hello(server_hello)
    server.on_record(finished)
    return client, server


def test_aead_loopback():
    client, server = _handshake()
    assert client.established and server.established
    _, app = server.on_record(client.seal(b"hello lock"))
    assert app == b"hello lock"
    assert client.open(server.seal(b"hello app")) == b"hello app"


def test_aead_wrong_psk_detected_by_client():
    with pytest.raises(HandshakeError):
        _handshake(client_psk=bytes(32))


def test_aead_replay_and_tamper_rejected():
    client, server = _handshake()
    rec = client.seal(b"unlock")
    server.on_record(rec)
    with pytest.raises(ReplayError):
        server.on_record(rec)
    tampered = bytearray(client.seal(b"unlock"))
    tampered[-1] ^= 1
    with pytest.raises(InvalidTag):
        server.on_record(bytes(tampered))
