"""Exercise the integrated device with a fake BLE pipe and real PSA crypto."""

import os
import subprocess

import pytest

from roguelock_hil.channels import AeadClient, PlaintextClient
from roguelock_hil.constants import DEV_PSK, DEV_USER_ID, DEV_USER_KEY, MsgType, Status
from roguelock_hil.messages import Message, actuation_payload


@pytest.mark.skipif(not os.environ.get("ROGUELOCK_DEVICE_HARNESS"), reason="no host harness")
@pytest.mark.parametrize("mode", ["aead", "plaintext"])
def test_device_protocol(mode):
    process = subprocess.Popen(
        [os.environ["ROGUELOCK_DEVICE_HARNESS"], mode],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    try:
        def exchange(record):
            process.stdin.write(record.hex() + "\n")
            process.stdin.flush()
            values = process.stdout.readline().strip()
            return [] if values == "-" else [bytes.fromhex(value) for value in values.split()]

        channel = AeadClient(DEV_PSK) if mode == "aead" else PlaintextClient()
        if mode == "aead":
            (hello,) = exchange(channel.client_hello())
            assert exchange(channel.on_server_hello(hello)) == []

        def request(kind, seq, payload=b""):
            message = Message(kind, seq, payload)
            return [Message.decode(channel.open(record))
                    for record in exchange(channel.seal(message.encode()))]

        (info,) = request(MsgType.GET_INFO, 1)
        assert info.status == Status.OK and info.payload[1] == 1
        (challenge,) = request(MsgType.GET_CHALLENGE, 2)
        proof = actuation_payload(DEV_USER_KEY, challenge.payload[1:], MsgType.UNLOCK, 3,
                                  DEV_USER_ID)
        response, event = request(MsgType.UNLOCK, 3, proof)
        assert response.status == Status.OK and response.payload[1] == 1
        assert event.type == MsgType.EVENT and event.payload == b"\x01\x01"
        (replay,) = request(MsgType.UNLOCK, 3, proof)
        assert replay.status == Status.BAD_CHALLENGE
    finally:
        process.terminate()
        process.wait(timeout=5)
