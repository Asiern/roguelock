"""Security layer (PROTOCOL.md §4): client (app) side, plus a lock-side AEAD
implementation used to test the client offline against the same spec the
firmware implements."""

from __future__ import annotations

import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .constants import Alert, RecordType, SecurityMode


class ChannelError(Exception):
    """Local protocol violation detected by this side."""


class AlertReceived(ChannelError):
    def __init__(self, alert: int) -> None:
        try:
            name = Alert(alert).name.lower()
        except ValueError:
            name = f"0x{alert:02x}"
        super().__init__(f"lock sent alert {name}")
        self.alert = alert


class HandshakeError(ChannelError):
    pass


class ReplayError(ChannelError):
    pass


def check_alert(record: bytes) -> None:
    if record and record[0] == RecordType.ALERT:
        raise AlertReceived(record[1] if len(record) > 1 else 0)


# --------------------------------------------------------------------------- #
# Plaintext


class PlaintextClient:
    mode = SecurityMode.PLAINTEXT

    def client_hello(self) -> bytes | None:
        return None  # no handshake

    def seal(self, app: bytes) -> bytes:
        return bytes([RecordType.DATA]) + app

    def open(self, record: bytes) -> bytes:
        check_alert(record)
        if not record or record[0] != RecordType.DATA:
            raise ChannelError("expected DATA record")
        return record[1:]


# --------------------------------------------------------------------------- #
# AEAD: PSK-authenticated ECDHE + AES-128-GCM

HS_CLIENT_HELLO = 0x01
HS_SERVER_HELLO = 0x02
HS_CLIENT_FINISHED = 0x03
SUITE_P256_HKDF_AES128GCM = 0x01
INFO_LABEL = b"roguelock/v1 aead"
PUB_LEN, RANDOM_LEN, MAC_LEN, TAG_LEN = 65, 16, 32, 16


def _pub_bytes(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def _ecdh(key: ec.EllipticCurvePrivateKey, peer: bytes) -> bytes:
    peer_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer)
    return key.exchange(ec.ECDH(), peer_key)


def _key_schedule(psk: bytes, shared: bytes, th: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    okm = HKDF(hashes.SHA256(), 96, salt=psk, info=INFO_LABEL + th).derive(shared)
    return okm[0:16], okm[16:32], okm[32:64], okm[64:96]  # k_a2l, k_l2a, fin_app, fin_lock


def _mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _nonce(ctr: int) -> bytes:
    return bytes(8) + struct.pack(">I", ctr)


class _AeadRecords:
    """Counter-nonce AES-GCM record protection shared by both sides."""

    def __init__(self, tx_key: bytes, rx_key: bytes, check_counter: bool = True) -> None:
        self._tx = AESGCM(tx_key)
        self._rx = AESGCM(rx_key)
        self._tx_ctr = 0
        self._rx_last: int | None = None
        self._check_counter = check_counter

    def seal(self, app: bytes) -> bytes:
        header = bytes([RecordType.DATA]) + struct.pack(">I", self._tx_ctr)
        ct = self._tx.encrypt(_nonce(self._tx_ctr), app, header)
        self._tx_ctr += 1
        return header + ct

    def open(self, record: bytes) -> bytes:
        if len(record) < 5 + TAG_LEN or record[0] != RecordType.DATA:
            raise ChannelError("malformed DATA record")
        ctr = struct.unpack_from(">I", record, 1)[0]
        if self._check_counter and self._rx_last is not None and ctr <= self._rx_last:
            raise ReplayError(f"stale counter {ctr} (last {self._rx_last})")
        app = self._rx.decrypt(_nonce(ctr), record[5:], record[:5])  # raises InvalidTag
        self._rx_last = ctr if self._rx_last is None else max(self._rx_last, ctr)
        return app


class AeadClient:
    mode = SecurityMode.AEAD

    def __init__(self, psk: bytes) -> None:
        self.psk = psk
        self._eph = ec.generate_private_key(ec.SECP256R1())
        self._hello = b""
        self._records: _AeadRecords | None = None

    @property
    def established(self) -> bool:
        return self._records is not None

    def client_hello(self) -> bytes:
        self._hello = (
            bytes([RecordType.HANDSHAKE, HS_CLIENT_HELLO, SUITE_P256_HKDF_AES128GCM])
            + _pub_bytes(self._eph)
            + os.urandom(RANDOM_LEN)
        )
        return self._hello

    def on_server_hello(self, record: bytes) -> bytes:
        """Verifies ServerHello and returns the ClientFinished record."""
        check_alert(record)
        if len(record) != 2 + PUB_LEN + RANDOM_LEN + MAC_LEN or record[:2] != bytes(
            [RecordType.HANDSHAKE, HS_SERVER_HELLO]
        ):
            raise HandshakeError("malformed ServerHello")
        lock_pub = record[2 : 2 + PUB_LEN]
        lock_random = record[2 + PUB_LEN : 2 + PUB_LEN + RANDOM_LEN]
        lock_mac = record[2 + PUB_LEN + RANDOM_LEN :]

        th = hashlib.sha256(self._hello + lock_pub + lock_random).digest()
        k_a2l, k_l2a, fin_app, fin_lock = _key_schedule(self.psk, _ecdh(self._eph, lock_pub), th)
        if not hmac.compare_digest(_mac(fin_lock, th), lock_mac):
            raise HandshakeError("lock failed PSK authentication (wrong PSK or MITM)")

        self._records = _AeadRecords(tx_key=k_a2l, rx_key=k_l2a)
        return bytes([RecordType.HANDSHAKE, HS_CLIENT_FINISHED]) + _mac(fin_app, th)

    def seal(self, app: bytes) -> bytes:
        if not self._records:
            raise ChannelError("handshake not complete")
        return self._records.seal(app)

    def open(self, record: bytes) -> bytes:
        check_alert(record)
        if not self._records:
            raise ChannelError("handshake not complete")
        return self._records.open(record)


class AeadServer:
    """Lock-side reference of the AEAD channel (mirrors aead_channel.cpp)."""

    def __init__(self, psk: bytes) -> None:
        self.psk = psk
        self._th = b""
        self._fin_app = b""
        self._records: _AeadRecords | None = None
        self._established = False

    @property
    def established(self) -> bool:
        return self._established

    def on_record(self, record: bytes) -> tuple[list[bytes], bytes | None]:
        """Returns (records to send back, decrypted app message or None)."""
        if record[:2] == bytes([RecordType.HANDSHAKE, HS_CLIENT_HELLO]) and not self._th:
            if len(record) != 3 + PUB_LEN + RANDOM_LEN or record[2] != SUITE_P256_HKDF_AES128GCM:
                raise HandshakeError("bad ClientHello")
            eph = ec.generate_private_key(ec.SECP256R1())
            lock_pub, lock_random = _pub_bytes(eph), os.urandom(RANDOM_LEN)
            self._th = hashlib.sha256(record + lock_pub + lock_random).digest()
            k_a2l, k_l2a, self._fin_app, fin_lock = _key_schedule(
                self.psk, _ecdh(eph, record[3 : 3 + PUB_LEN]), self._th
            )
            self._records = _AeadRecords(tx_key=k_l2a, rx_key=k_a2l)
            hello = bytes([RecordType.HANDSHAKE, HS_SERVER_HELLO]) + lock_pub + lock_random
            return [hello + _mac(fin_lock, self._th)], None
        if record[:2] == bytes([RecordType.HANDSHAKE, HS_CLIENT_FINISHED]) and self._th:
            if not hmac.compare_digest(_mac(self._fin_app, self._th), record[2:]):
                raise HandshakeError("bad ClientFinished")
            self._established = True
            return [], None
        if record[:1] == bytes([RecordType.DATA]) and self._established and self._records:
            return [], self._records.open(record)
        raise ChannelError("unexpected record")

    def seal(self, app: bytes) -> bytes:
        if not self._established or not self._records:
            raise ChannelError("handshake not complete")
        return self._records.seal(app)


class DtlsClient:
    """Placeholder: DTLS mode is specified but not implemented yet."""

    mode = SecurityMode.DTLS

    def client_hello(self) -> bytes:
        raise NotImplementedError("DTLS client not implemented")


def make_client(mode: SecurityMode, psk: bytes):
    if mode == SecurityMode.PLAINTEXT:
        return PlaintextClient()
    if mode == SecurityMode.AEAD:
        return AeadClient(psk)
    return DtlsClient()
