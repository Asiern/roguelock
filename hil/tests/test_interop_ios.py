"""Wire compatibility of the iOS app's protocol core (apps/ios/Keychain/
Lock/Core) with the Python reference, which mirrors the firmware.

Compiles the Swift sources for macOS with swiftc and drives them through
apps/ios/Interop/main.swift. Skipped when swiftc is unavailable.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from roguelock_hil.channels import AeadServer
from roguelock_hil.constants import DEV_PSK, DEV_USER_ID, DEV_USER_KEY, MsgType
from roguelock_hil.fragment import fragment
from roguelock_hil.messages import Message, actuation_proof

IOS = Path(__file__).resolve().parents[2] / "apps" / "ios"


@pytest.fixture(scope="module")
def swift(tmp_path_factory):
    if not shutil.which("swiftc"):
        pytest.skip("swiftc not available")
    binary = tmp_path_factory.mktemp("interop") / "interop"
    sources = sorted((IOS / "Keychain" / "Lock" / "Core").glob("*.swift"))
    subprocess.run(
        ["swiftc", "-O", *map(str, sources), str(IOS / "Interop" / "main.swift"), "-o", str(binary)],
        check=True,
        capture_output=True,
    )
    proc = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def call(*args: str) -> str:
        proc.stdin.write(" ".join(args) + "\n")
        proc.stdin.flush()
        return proc.stdout.readline().strip()

    yield call
    proc.stdin.close()
    proc.wait(timeout=5)


def _aead_session(swift, server_psk=DEV_PSK):
    assert swift("mode", "aead", DEV_PSK.hex()) == "ok"
    server = AeadServer(server_psk)
    (server_hello,), _ = server.on_record(bytes.fromhex(swift("hello")))
    reply = swift("server", server_hello.hex())
    return server, reply


def test_aead_handshake_and_records(swift):
    server, finished = _aead_session(swift)
    server.on_record(bytes.fromhex(finished))
    assert server.established

    msg = Message(MsgType.GET_INFO, 1).encode()
    _, app = server.on_record(bytes.fromhex(swift("seal", msg.hex())))
    assert app == msg

    resp = Message(MsgType.GET_INFO | 0x40, 1, b"\x00").encode()
    assert swift("open", server.seal(resp).hex()) == resp.hex()


def test_aead_app_rejects_lock_with_wrong_psk(swift):
    _, reply = _aead_session(swift, server_psk=bytes(32))
    assert reply == "err handshake_failed"


def test_aead_app_detects_replayed_lock_record(swift):
    server, finished = _aead_session(swift)
    server.on_record(bytes.fromhex(finished))
    record = server.seal(b"\x01\x41\x00\x01\x00\x01\x00")
    assert swift("open", record.hex()) == "01410001000100"
    assert swift("open", record.hex()) == "err replay_detected"


def test_aead_app_reports_lock_alert(swift):
    _aead_session(swift)
    assert swift("open", "1503") == "err alert_replay"


def test_actuation_proof_matches(swift):
    challenge = bytes(range(16))
    expected = actuation_proof(DEV_USER_KEY, challenge, MsgType.UNLOCK, 513, DEV_USER_ID)
    got = swift("proof", DEV_USER_KEY.hex(), challenge.hex(), str(MsgType.UNLOCK.value), "513", str(DEV_USER_ID))
    assert got == expected.hex()


@pytest.mark.parametrize("size,max_fragment", [(0, 20), (19, 20), (200, 20), (300, 182)])
def test_fragmentation_matches(swift, size, max_fragment):
    msg = bytes(i & 0xFF for i in range(size))
    got = swift("frag", str(max_fragment), msg.hex()).split(",")
    assert got == [f.hex() for f in fragment(msg, max_fragment)]
