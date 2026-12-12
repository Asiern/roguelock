"""Lock protocol messages (PROTOCOL.md §5)."""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

from .constants import PROTOCOL_VERSION, RESPONSE_BIT, LockState, MsgType, Status

HEADER = struct.Struct(">BBHH")


@dataclass
class Message:
    type: int
    seq: int
    payload: bytes = b""
    version: int = PROTOCOL_VERSION

    def encode(self) -> bytes:
        return HEADER.pack(self.version, self.type, self.seq, len(self.payload)) + self.payload

    @classmethod
    def decode(cls, raw: bytes) -> Message:
        if len(raw) < HEADER.size:
            raise ValueError("short message")
        version, type_, seq, length = HEADER.unpack_from(raw)
        if len(raw) != HEADER.size + length:
            raise ValueError("length mismatch")
        return cls(type_, seq, raw[HEADER.size :], version)

    @property
    def is_response(self) -> bool:
        return self.type != MsgType.EVENT and bool(self.type & RESPONSE_BIT)

    @property
    def status(self) -> Status:
        return Status(self.payload[0])


@dataclass
class Info:
    protocol: int
    firmware: tuple[int, int, int]
    supported_modes: int
    active_mode: int
    lock_state: LockState
    model: str

    @classmethod
    def parse(cls, body: bytes) -> Info:
        proto, a, b, c, modes, active, state, n = struct.unpack_from(">8B", body)
        return cls(proto, (a, b, c), modes, active, LockState(state), body[8 : 8 + n].decode())


def actuation_proof(user_key: bytes, challenge: bytes, type_: int, seq: int, user_id: int) -> bytes:
    """proof = HMAC-SHA256(k_user, challenge || type || seq || user_id)."""
    data = challenge + struct.pack(">BHH", type_, seq, user_id)
    return hmac.new(user_key, data, hashlib.sha256).digest()


def actuation_payload(user_key: bytes, challenge: bytes, type_: int, seq: int, user_id: int) -> bytes:
    return struct.pack(">H", user_id) + actuation_proof(user_key, challenge, type_, seq, user_id)
