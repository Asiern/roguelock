from __future__ import annotations

import asyncio
import os

import pytest

from roguelock_hil.ble import BleLink, LockClient, find_lock
from roguelock_hil.channels import make_client
from roguelock_hil.constants import DEV_PSK, SecurityMode
from roguelock_hil.control import Control, ControlError

PORT = os.environ.get("ROGUELOCK_PORT", "/dev/cu.usbserial-0001")
ADDRESS = os.environ.get("ROGUELOCK_ADDRESS")  # optional: pin one lock if several
RESET_METHOD = os.environ.get("ROGUELOCK_RESET_METHOD", "hardware")


@pytest.fixture(scope="session")
def control():
    if not os.path.exists(PORT):
        pytest.skip(f"RogueLock not connected at {PORT} (set ROGUELOCK_PORT)")
    c = Control(PORT)
    yield c
    c.close()


@pytest.fixture
def lock(control: Control) -> Control:
    """A freshly rebooted RogueLock with default settings."""
    if RESET_METHOD == "software":
        control.soft_reset()
    elif RESET_METHOD == "hardware":
        control.hard_reset()
    else:
        pytest.fail("ROGUELOCK_RESET_METHOD must be hardware or software")
    return control


@pytest.fixture
async def connect(lock: Control):
    """connect(mode, psk) -> LockClient with the handshake already done."""
    links: list[BleLink] = []

    async def _connect(mode: SecurityMode, psk: bytes = DEV_PSK, handshake: bool = True):
        # Scan every time: after a reset the lock must be seen advertising
        # again before CoreBluetooth/BlueZ can connect reliably.
        link = BleLink(await find_lock(ADDRESS))
        await link.connect()
        links.append(link)
        client = LockClient(link, make_client(mode, psk))
        if handshake:
            await client.handshake()
        return client

    yield _connect

    # Let the lock drop the link so the central sees a clean disconnect
    # instead of a supervision timeout when the next test resets the board.
    for link in links:
        if link.connected:
            mark = lock.mark()
            try:
                lock.call("disconnect")
                lock.wait_event("disconnect", since=mark, timeout=3)
            except ControlError:
                pass
        await link.close()
    await asyncio.sleep(0.3)
