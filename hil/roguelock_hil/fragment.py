"""GATT fragmentation (PROTOCOL.md §3)."""

from __future__ import annotations

START = 0x80
END = 0x40
INDEX_MASK = 0x3F


class FragmentError(Exception):
    pass


def fragment(msg: bytes, max_fragment: int) -> list[bytes]:
    """Split a transport message; `max_fragment` includes the header (ATT_MTU - 3)."""
    chunk = max(1, max_fragment - 1)
    out: list[bytes] = []
    off = 0
    index = 0
    while True:
        part = msg[off : off + chunk]
        hdr = index & INDEX_MASK
        if off == 0:
            hdr |= START
        if off + len(part) == len(msg):
            hdr |= END
        out.append(bytes([hdr]) + part)
        off += len(part)
        index += 1
        if off >= len(msg):
            return out


class Reassembler:
    def __init__(self, max_message: int) -> None:
        self.max_message = max_message
        self.reset()

    def reset(self) -> None:
        self._buf = bytearray()
        self._active = False
        self._next = 0

    def feed(self, frag: bytes) -> bytes | None:
        """Returns the complete message, None if incomplete; raises FragmentError."""
        if not frag:
            self.reset()
            raise FragmentError("empty fragment")
        hdr, index = frag[0], frag[0] & INDEX_MASK
        if hdr & START:
            self.reset()
            self._active = True
        elif not self._active:
            raise FragmentError("continuation without start")
        if index != self._next:
            self.reset()
            raise FragmentError("fragment out of order")
        if len(self._buf) + len(frag) - 1 > self.max_message:
            self.reset()
            raise FragmentError("message too large")
        self._buf += frag[1:]
        self._next = (self._next + 1) & INDEX_MASK
        if hdr & END:
            msg = bytes(self._buf)
            self.reset()
            return msg
        return None
