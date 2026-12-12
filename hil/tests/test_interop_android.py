"""Exercise the Android protocol core against the Python lock reference."""

import shutil
import subprocess
from pathlib import Path

import pytest

from roguelock_hil.channels import AeadServer
from roguelock_hil.constants import DEV_PSK, DEV_USER_ID, DEV_USER_KEY, MsgType
from roguelock_hil.fragment import fragment
from roguelock_hil.messages import Message, actuation_proof

ANDROID = Path(__file__).resolve().parents[2] / "apps" / "android"


@pytest.fixture(scope="module")
def android():
    if not shutil.which("java"):
        pytest.skip("Java runtime unavailable")
    subprocess.run(
        [str(ANDROID / "gradlew"), "--no-daemon", "-p", str(ANDROID), ":interop:interopJar"],
        check=True, capture_output=True, text=True,
    )
    proc = subprocess.Popen(
        ["java", "-jar", str(ANDROID / "interop/build/libs/interop-interop.jar")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
    )

    def call(*args):
        proc.stdin.write(" ".join(args) + "\n")
        proc.stdin.flush()
        return proc.stdout.readline().strip()

    yield call
    proc.stdin.close()
    proc.wait(timeout=5)


def handshake(android, server_psk=DEV_PSK):
    assert android("mode", "aead", DEV_PSK.hex()) == "ok"
    server = AeadServer(server_psk)
    (hello,), _ = server.on_record(bytes.fromhex(android("hello")))
    return server, android("server", hello.hex())


def test_aead_interoperability_and_replay(android):
    server, finished = handshake(android)
    server.on_record(bytes.fromhex(finished))
    assert server.established
    message = Message(MsgType.GET_INFO, 1).encode()
    assert server.on_record(bytes.fromhex(android("seal", message.hex())))[1] == message
    response = Message(MsgType.GET_INFO | 0x40, 1, b"\x00").encode()
    record = server.seal(response)
    assert android("open", record.hex()) == response.hex()
    assert android("open", record.hex()).startswith("err ")


def test_wrong_psk_and_tampered_record(android):
    _, result = handshake(android, bytes(32))
    assert result.startswith("err ")
    server, finished = handshake(android)
    server.on_record(bytes.fromhex(finished))
    record = server.seal(b"response")
    corrupted = record[:-1] + bytes([record[-1] ^ 1])
    assert android("open", corrupted.hex()).startswith("err ")
    assert android("open", record.hex()) == b"response".hex()


def test_invalid_server_point_is_rejected(android):
    assert android("mode", "aead", DEV_PSK.hex()) == "ok"
    android("hello")
    invalid = b"\x16\x02\x04" + bytes(112)
    assert android("server", invalid.hex()).startswith("err ")


def test_actuation_proof(android):
    challenge = bytes(range(16))
    expected = actuation_proof(DEV_USER_KEY, challenge, MsgType.UNLOCK, 513, DEV_USER_ID)
    assert android("proof", DEV_USER_KEY.hex(), challenge.hex(), "16", "513", str(DEV_USER_ID)) == expected.hex()


@pytest.mark.parametrize("size,maximum", [(0, 20), (19, 20), (200, 20), (1024, 20), (300, 182)])
def test_fragmentation(android, size, maximum):
    message = bytes(i & 0xFF for i in range(size))
    parts = android("frag", str(maximum), message.hex()).split(",")
    assert parts == [part.hex() for part in fragment(message, maximum)]
    for part in parts[:-1]:
        assert android("feed", part) == "pending"
    assert android("feed", parts[-1]) == "message:" + message.hex()


def test_bad_fragment_sequences(android):
    assert android("feed", "0101").startswith("err ")
    assert android("feed", "8001") == "pending"
    assert android("feed", "4202").startswith("err ")
    assert android("feed", "c003") == "message:03"


def test_plaintext_and_alert(android):
    assert android("mode", "plaintext", "") == "ok"
    assert android("seal", "0102") == "170102"
    assert android("open", "170102") == "0102"
    assert android("open", "1503").startswith("err ")
