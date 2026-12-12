"""Reference BLE client: plays the app's role against RogueLock.

Used to self-test the emulated lock and as the attacker's tool in scenarios
(it can send arbitrary or replayed records)."""

from __future__ import annotations

import asyncio
import struct

from bleak import BleakClient, BleakScanner
from bleak.exc import BleakError
from bleak.backends.device import BLEDevice

from .channels import ChannelError, check_alert
from .constants import (
    MAX_MESSAGE,
    RESPONSE_BIT,
    RX_CHAR_UUID,
    SERVICE_UUID,
    TX_CHAR_UUID,
    MsgType,
    Status,
)
from .fragment import Reassembler, fragment
from .messages import Info, Message, actuation_payload


async def find_lock(address: str | None = None, timeout: float = 10.0) -> BLEDevice:
    """Scans for a RogueLock advertising the service (optionally a given address)."""

    def match(d: BLEDevice, ad) -> bool:
        if address and d.address.lower() != address.lower():
            return False
        return SERVICE_UUID in [u.lower() for u in ad.service_uuids]

    device = await BleakScanner.find_device_by_filter(match, timeout=timeout)
    if device is None:
        raise RuntimeError("no RogueLock found")
    return device


class BleLink:
    """GATT byte pipe: sends/receives whole transport messages (records)."""

    def __init__(self, device: BLEDevice | str, timeout: float = 10.0) -> None:
        self._device = device
        self._timeout = timeout
        self._client = BleakClient(device, timeout=timeout)
        self._reasm = Reassembler(MAX_MESSAGE)
        self._rx: asyncio.Queue[bytes] = asyncio.Queue()
        self.sent: list[bytes] = []
        self.received: list[bytes] = []
        self.connect_attempts = 0

    async def connect(self, attempts: int = 3) -> None:
        """Connects and subscribes to TX. Retries because a host central
        (notably macOS in a busy 2.4 GHz environment) sometimes never sends
        the connection request; the lock then sees nothing and a fresh
        attempt usually succeeds."""
        for attempt in range(1, attempts + 1):
            self.connect_attempts = attempt
            try:
                await self._client.connect()
                await self._client.start_notify(TX_CHAR_UUID, self._on_notify)
                return
            except (asyncio.TimeoutError, BleakError):
                await self.close()
                if attempt == attempts:
                    raise
                self._client = BleakClient(self._device, timeout=self._timeout)

    async def close(self) -> None:
        if self._client.is_connected:
            await self._client.disconnect()

    @property
    def connected(self) -> bool:
        return self._client.is_connected

    def _on_notify(self, _char, data: bytearray) -> None:
        msg = self._reasm.feed(bytes(data))
        if msg is not None:
            self.received.append(msg)
            self._rx.put_nowait(msg)

    async def send(self, record: bytes) -> None:
        self.sent.append(record)
        max_fragment = max(20, self._client.mtu_size - 3)
        for frag in fragment(record, max_fragment):
            await self._client.write_gatt_char(RX_CHAR_UUID, frag, response=True)

    async def recv(self, timeout: float = 5.0) -> bytes:
        return await asyncio.wait_for(self._rx.get(), timeout)


class LockClient:
    """Lock protocol over a BleLink + security channel."""

    def __init__(self, link: BleLink, channel) -> None:
        self.link = link
        self.channel = channel
        self.events: list[Message] = []
        self._seq = 0

    async def handshake(self) -> None:
        hello = self.channel.client_hello()
        if hello is None:
            return
        await self.link.send(hello)
        finished = self.channel.on_server_hello(await self.link.recv())
        await self.link.send(finished)

    def next_seq(self) -> int:
        self._seq = (self._seq + 1) & 0xFFFF
        return self._seq

    async def send_message(self, msg: Message) -> bytes:
        record = self.channel.seal(msg.encode())
        await self.link.send(record)
        return record

    async def recv_response(self, seq: int, timeout: float = 5.0) -> Message:
        while True:
            record = await self.link.recv(timeout)
            check_alert(record)
            msg = Message.decode(self.channel.open(record))
            if msg.type == MsgType.EVENT:
                self.events.append(msg)
            elif msg.is_response and msg.seq == seq:
                return msg
            else:
                raise ChannelError(f"unexpected message type=0x{msg.type:02x} seq={msg.seq}")

    async def request(self, type_: MsgType, payload: bytes = b"") -> Message:
        msg = Message(type_, self.next_seq(), payload)
        await self.send_message(msg)
        resp = await self.recv_response(msg.seq)
        if resp.type != type_ | RESPONSE_BIT:
            raise ChannelError(f"response type 0x{resp.type:02x} for 0x{type_:02x}")
        return resp

    async def get_info(self) -> Info:
        resp = await self.request(MsgType.GET_INFO)
        if resp.status != Status.OK:
            raise ChannelError(f"GET_INFO: {resp.status.name}")
        return Info.parse(resp.payload[1:])

    async def get_challenge(self) -> bytes:
        resp = await self.request(MsgType.GET_CHALLENGE)
        if resp.status != Status.OK:
            raise ChannelError(f"GET_CHALLENGE: {resp.status.name}")
        return resp.payload[1:17]

    def build_actuation(self, type_: MsgType, user_id: int, key: bytes, challenge: bytes) -> Message:
        seq = self.next_seq()
        return Message(type_, seq, actuation_payload(key, challenge, type_, seq, user_id))

    async def actuate(self, type_: MsgType, user_id: int, key: bytes) -> Message:
        """GET_CHALLENGE + LOCK/UNLOCK. Returns the response (status, lock_state)."""
        challenge = await self.get_challenge()
        msg = self.build_actuation(type_, user_id, key, challenge)
        await self.send_message(msg)
        return await self.recv_response(msg.seq)

    async def unlock(self, user_id: int, key: bytes) -> Message:
        return await self.actuate(MsgType.UNLOCK, user_id, key)

    async def lock(self, user_id: int, key: bytes) -> Message:
        return await self.actuate(MsgType.LOCK, user_id, key)


def lock_state_of(resp: Message) -> int:
    return struct.unpack_from(">B", resp.payload, 1)[0]
