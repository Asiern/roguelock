"""Wire constants. Must match firmware/src/config.h and PROTOCOL.md."""

from enum import IntEnum

PROTOCOL_VERSION = 1

SERVICE_UUID = "9a7e0001-6f2b-4c1e-9b8a-526f67754c6b"
RX_CHAR_UUID = "9a7e0002-6f2b-4c1e-9b8a-526f67754c6b"  # central -> lock (write)
TX_CHAR_UUID = "9a7e0003-6f2b-4c1e-9b8a-526f67754c6b"  # lock -> central (notify)

MAX_MESSAGE = 1024

# Development-only credentials (PROTOCOL.md §8).
DEV_PSK = bytes(range(0x00, 0x20))
DEV_USER_ID = 1
DEV_USER_KEY = bytes(range(0x20, 0x40))


class SecurityMode(IntEnum):
    PLAINTEXT = 0
    AEAD = 1
    DTLS = 2


class RecordType(IntEnum):
    ALERT = 0x15
    HANDSHAKE = 0x16
    DATA = 0x17


class Alert(IntEnum):
    HANDSHAKE_FAILURE = 0x01
    DECRYPT_ERROR = 0x02
    REPLAY = 0x03
    UNEXPECTED_MESSAGE = 0x04
    UNSUPPORTED_MODE = 0x05
    INTERNAL_ERROR = 0x06


class MsgType(IntEnum):
    GET_INFO = 0x01
    GET_CHALLENGE = 0x02
    UNLOCK = 0x10
    LOCK = 0x11
    GET_STATUS = 0x20
    EVENT = 0x80


RESPONSE_BIT = 0x40


class Status(IntEnum):
    OK = 0x00
    DENIED = 0x01
    BAD_CHALLENGE = 0x02
    BAD_REQUEST = 0x03
    UNSUPPORTED = 0x04
    INTERNAL_ERROR = 0xFF


class LockState(IntEnum):
    LOCKED = 0
    UNLOCKED = 1
