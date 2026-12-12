# RogueLock Zephyr firmware

This is the nRF52840 DK Zephyr port of the
[ESP32 RogueLock protocol](../firmware-esp32/PROTOCOL.md). It implements the
BLE byte pipe, lock commands, USB serial control, plaintext mode and the
PSK-authenticated AEAD mode. DTLS responds with an unsupported-mode alert, as
in the reference firmware.

This is **test firmware, not a production lock**: its default credentials are
public, it supports intentionally insecure test switches, and its control
events can expose decrypted application data.

## Build and flash

With a configured Zephyr 4.1 workspace and SDK, from this directory:

```sh
west build -b nrf52840dk/nrf52840 .
west flash
```

Flashing overwrites the firmware on the connected board. The serial control
channel uses the board's console UART at 115200 baud.

## Hardware-in-the-loop tests

From `../hil`, use the DK's serial port and the software-reset option:

```sh
ROGUELOCK_PORT=/dev/cu.usbmodem... ROGUELOCK_RESET_METHOD=software \
  uv run --group dev pytest -q tests/test_roguelock.py
```

Replace the port with the board's actual serial device. BLE tests require a
Bluetooth adapter and operating-system permission for the process running
the tests.

The nRF52840 build uses the optimized P-256 PSA driver and a hardware-seeded
CTR-DRBG for AEAD handshakes. The default software P-256 implementation can
take longer than the clients' five-second response timeout.
