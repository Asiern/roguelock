"""Run with ROGUELOCK_SECURITY_HARNESS set to a host-built security_harness."""

import os
import subprocess

import pytest

from roguelock_hil.channels import AeadClient, HandshakeError


@pytest.mark.skipif(not os.environ.get("ROGUELOCK_SECURITY_HARNESS"), reason="no host harness")
def test_aead_interoperability_and_replay():
    process = subprocess.Popen(
        [os.environ["ROGUELOCK_SECURITY_HARNESS"]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        def exchange(command, value):
            process.stdin.write(f"{command} {value.hex()}\n")
            process.stdin.flush()
            return process.stdout.readline().strip().split()

        client = AeadClient(bytes(range(32)))
        kind, hello, _ = exchange("r", client.client_hello())
        assert kind == "0"
        finished = client.on_server_hello(bytes.fromhex(hello))
        assert exchange("r", finished)[0] == "0"
        captured = client.seal(b"request")
        kind, _, app = exchange("r", captured)
        assert kind == "1" and bytes.fromhex(app) == b"request"
        reply = bytes.fromhex(exchange("s", b"response")[0])
        assert client.open(reply) == b"response"
        kind, alert, _ = exchange("r", captured)
        assert kind == "2" and bytes.fromhex(alert) == bytes([0x15, 0x03])
    finally:
        process.terminate()
        process.wait(timeout=5)


@pytest.mark.skipif(not os.environ.get("ROGUELOCK_SECURITY_HARNESS"), reason="no host harness")
@pytest.mark.parametrize("mode,record,kind,reply,app", [
    ("plaintext", b"\x17hello", "1", "-", b"hello".hex()),
    ("plaintext", b"\x16\x01", "2", "1505", "-"),
    ("dtls", b"\x17hello", "2", "1505", "-"),
    ("aead", b"\x17hello", "2", "1504", "-"),
])
def test_modes_fail_closed(mode, record, kind, reply, app):
    result = subprocess.run(
        [os.environ["ROGUELOCK_SECURITY_HARNESS"], mode],
        input=f"r {record.hex()}\n", capture_output=True, text=True, check=True,
    )
    assert result.stdout.strip().split() == [kind, reply, app]


@pytest.mark.skipif(not os.environ.get("ROGUELOCK_SECURITY_HARNESS"), reason="no host harness")
def test_wrong_psk_and_corrupt_tag_are_rejected():
    process = subprocess.Popen(
        [os.environ["ROGUELOCK_SECURITY_HARNESS"]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        def exchange(value):
            process.stdin.write(f"r {value.hex()}\n")
            process.stdin.flush()
            return process.stdout.readline().strip().split()

        wrong_client = AeadClient(bytes(32))
        _, hello, _ = exchange(wrong_client.client_hello())
        with pytest.raises(HandshakeError):
            wrong_client.on_server_hello(bytes.fromhex(hello))
        assert exchange(b"\x16\x03" + bytes(32))[:2] == ["2", "1501"]
    finally:
        process.terminate()
        process.wait(timeout=5)

    process = subprocess.Popen(
        [os.environ["ROGUELOCK_SECURITY_HARNESS"]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        def exchange(value):
            process.stdin.write(f"r {value.hex()}\n")
            process.stdin.flush()
            return process.stdout.readline().strip().split()

        client = AeadClient(bytes(range(32)))
        _, hello, _ = exchange(client.client_hello())
        exchange(client.on_server_hello(bytes.fromhex(hello)))
        data = bytearray(client.seal(b"request"))
        data[-1] ^= 1
        assert exchange(data)[:2] == ["2", "1502"]
    finally:
        process.terminate()
        process.wait(timeout=5)
