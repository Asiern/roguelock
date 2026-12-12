"""Serial control channel client (PROTOCOL.md §6)."""

from __future__ import annotations

import itertools
import json
import queue
import threading
import time
from collections.abc import Callable
from typing import Any

import serial


class ControlError(Exception):
    pass


Event = dict[str, Any]


class Control:
    """Talks to RogueLock over USB serial.

    Lines that start with '{' are JSON frames: responses (with "id") are routed
    to the waiting call(); events (with "evt") are recorded in `events`. Any
    other line is firmware debug output and goes to `log`.
    """

    def __init__(self, port: str, baud: int = 115200) -> None:
        # No DTR/RTS on open: the ESP32 dev board wires them to EN/IO0.
        self._ser = serial.Serial()
        self._ser.port = port
        self._ser.baudrate = baud
        self._ser.timeout = 0.1
        self._ser.dtr = False
        self._ser.rts = False
        self._ser.open()

        self.events: list[Event] = []
        self.log: list[str] = []
        self._cond = threading.Condition()
        self._pending: dict[int, queue.Queue[dict]] = {}
        self._ids = itertools.count(1)
        self._epoch = 0  # index of the first event after the last reset
        self._stop = threading.Event()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    # -- lifecycle ----------------------------------------------------------

    def close(self) -> None:
        self._stop.set()
        self._reader.join(timeout=1)
        self._ser.close()

    def hard_reset(self, timeout: float = 5.0) -> Event:
        """Pulses EN through RTS and waits for the boot event."""
        mark = self.mark()
        self._ser.dtr = False
        self._ser.rts = True
        time.sleep(0.1)
        self._ser.rts = False
        boot = self.wait_event("boot", since=mark, timeout=timeout)
        with self._cond:
            self._epoch = self.events.index(boot, mark)
        return boot

    def soft_reset(self, timeout: float = 5.0) -> Event:
        """Requests a software reboot and waits for the next boot event."""
        mark = self.mark()
        self.call("reset", timeout=timeout)
        boot = self.wait_event("boot", since=mark, timeout=timeout)
        with self._cond:
            self._epoch = self.events.index(boot, mark)
        return boot

    # -- requests -----------------------------------------------------------

    def call(self, cmd: str, timeout: float = 3.0, **params: Any) -> dict:
        id_ = next(self._ids)
        box: queue.Queue[dict] = queue.Queue(maxsize=1)
        self._pending[id_] = box
        try:
            self._ser.write((json.dumps({"id": id_, "cmd": cmd, **params}) + "\n").encode())
            try:
                resp = box.get(timeout=timeout)
            except queue.Empty:
                raise ControlError(f"{cmd}: no response within {timeout}s") from None
        finally:
            self._pending.pop(id_, None)
        if not resp.get("ok"):
            raise ControlError(f"{cmd}: {resp.get('error', 'failed')}")
        return resp

    def configure(self, security: str | None = None, flaws: list[str] | None = None) -> dict:
        params: dict[str, Any] = {}
        if security is not None:
            params["security"] = security
        if flaws is not None:
            params["flaws"] = flaws
        return self.call("configure", **params)

    def state(self) -> dict:
        return self.call("get_state")

    # -- events -------------------------------------------------------------

    def mark(self) -> int:
        with self._cond:
            return len(self.events)

    def events_since(self, mark: int, evt: str | None = None) -> list[Event]:
        with self._cond:
            return [e for e in self.events[mark:] if evt is None or e.get("evt") == evt]

    def wait_event(
        self,
        evt: str,
        pred: Callable[[Event], bool] | None = None,
        since: int | None = None,
        timeout: float = 5.0,
    ) -> Event:
        """Waits for a matching event. By default it also matches events
        already received since the last hard_reset(); pass since=mark() to
        only match new ones."""
        deadline = time.monotonic() + timeout
        start = self._epoch if since is None else since
        with self._cond:
            while True:
                for e in self.events[start:]:
                    if e.get("evt") == evt and (pred is None or pred(e)):
                        return e
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ControlError(f"timeout waiting for event {evt!r}")
                self._cond.wait(remaining)

    # -- reader -------------------------------------------------------------

    def _read_loop(self) -> None:
        buf = b""
        while not self._stop.is_set():
            try:
                chunk = self._ser.read(256)
            except serial.SerialException:
                return
            if not chunk:
                continue
            buf += chunk
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                self._handle_line(raw.decode(errors="replace").rstrip("\r"))

    def _handle_line(self, line: str) -> None:
        if not line.startswith("{"):
            if line:
                self.log.append(line)
            return
        try:
            frame = json.loads(line)
        except json.JSONDecodeError:
            self.log.append(line)
            return
        if "evt" in frame:
            with self._cond:
                self.events.append(frame)
                self._cond.notify_all()
        elif "id" in frame and frame["id"] in self._pending:
            self._pending[frame["id"]].put(frame)
        else:
            self.log.append(line)
