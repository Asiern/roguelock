"""HIL self-tests of the emulated lock: the reference client plays the app.

These check that RogueLock implements PROTOCOL.md and that each flaw switch
really opens the weakness it claims to, so app tests built on it are sound.
"""

import pytest

from roguelock_hil.channels import AlertReceived, HandshakeError
from roguelock_hil.constants import (
    DEV_USER_ID,
    DEV_USER_KEY,
    Alert,
    LockState,
    MsgType,
    SecurityMode,
    Status,
)
from roguelock_hil.ble import lock_state_of

pytestmark = pytest.mark.hil

MODES = [("plaintext", SecurityMode.PLAINTEXT), ("aead", SecurityMode.AEAD)]


@pytest.mark.parametrize("name,mode", MODES)
async def test_get_info(lock, connect, name, mode):
    lock.configure(security=name)
    client = await connect(mode)
    info = await client.get_info()
    assert info.protocol == 1
    assert info.active_mode == mode
    assert info.supported_modes & (1 << mode)
    assert info.lock_state == LockState.LOCKED
    lock.wait_event("session", lambda e: e["state"] == "established")


@pytest.mark.parametrize("name,mode", MODES)
async def test_unlock_then_lock(lock, connect, name, mode):
    lock.configure(security=name)
    client = await connect(mode)

    resp = await client.unlock(DEV_USER_ID, DEV_USER_KEY)
    assert resp.status == Status.OK
    assert lock_state_of(resp) == LockState.UNLOCKED
    assert lock.state()["lock"] == "unlocked"

    resp = await client.lock(DEV_USER_ID, DEV_USER_KEY)
    assert resp.status == Status.OK
    assert lock.state()["lock"] == "locked"


async def test_wrong_user_key_denied(lock, connect):
    client = await connect(SecurityMode.AEAD)
    resp = await client.unlock(DEV_USER_ID, bytes(32))
    assert resp.status == Status.DENIED
    assert lock.state()["lock"] == "locked"


async def test_unlock_without_challenge_rejected(lock, connect):
    client = await connect(SecurityMode.AEAD)
    msg = client.build_actuation(MsgType.UNLOCK, DEV_USER_ID, DEV_USER_KEY, bytes(16))
    await client.send_message(msg)
    assert (await client.recv_response(msg.seq)).status == Status.BAD_CHALLENGE


@pytest.mark.parametrize("flaws,expected", [([], Status.BAD_CHALLENGE), (["reuse_challenge"], Status.OK)])
async def test_replayed_unlock_message(lock, connect, flaws, expected):
    """Plaintext replay of a captured UNLOCK: rejected unless reuse_challenge."""
    lock.configure(security="plaintext", flaws=flaws)
    client = await connect(SecurityMode.PLAINTEXT)
    assert (await client.unlock(DEV_USER_ID, DEV_USER_KEY)).status == Status.OK
    lock.call("set_lock", state="locked")

    captured = client.link.sent[-1]
    await client.link.send(captured)
    resp = await client.recv_response(client._seq)
    assert resp.status == expected


async def test_aead_record_replay_alert(lock, connect):
    client = await connect(SecurityMode.AEAD)
    await client.get_info()
    await client.link.send(client.link.sent[-1])
    with pytest.raises(AlertReceived) as exc:
        await client.recv_response(seq=0)
    assert exc.value.alert == Alert.REPLAY


async def test_aead_wrong_psk_fails_handshake(lock, connect):
    with pytest.raises(HandshakeError):
        await connect(SecurityMode.AEAD, psk=bytes(32))


async def test_plaintext_client_against_aead_lock(lock, connect):
    """Downgrade attempt: lock in AEAD mode must refuse plaintext DATA."""
    client = await connect(SecurityMode.PLAINTEXT)
    with pytest.raises(AlertReceived) as exc:
        await client.get_info()
    assert exc.value.alert == Alert.UNEXPECTED_MESSAGE
    lock.wait_event("session", lambda e: e["state"] == "failed")


async def test_dtls_mode_not_implemented(lock, connect):
    lock.configure(security="dtls")
    client = await connect(SecurityMode.PLAINTEXT)  # any record will do
    with pytest.raises(AlertReceived) as exc:
        await client.get_info()
    assert exc.value.alert == Alert.UNSUPPORTED_MODE
