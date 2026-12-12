# RogueLock protocol

RogueLock is an emulated BLE lock running on an ESP32. It is the controlled
counterpart for the layer-3 (BLE channel) tests of the DevSecOps pipeline. It
exposes two interfaces:

- **BLE** to the app under test: a layered protocol (§2–§5) with a pluggable
  security layer.
- **USB serial** to the HIL orchestrator on the self-hosted GitHub runner: a
  JSON control channel (§6) to configure scenarios and collect the exchange log.

```
 App (phone)                         RogueLock (ESP32)                 Runner
┌──────────────────┐   BLE    ┌──────────────────────────┐   USB   ┌──────────────┐
│ Lock protocol §5 │◄────────►│ Lock protocol §5 · Lock  │◄───────►│ Orchestrator │
│ SecureChannel §4 │          │ SecureChannel §4         │ JSON §6 │  (pytest)    │
│ Fragmentation §3 │          │ Fragmentation §3         │         └──────────────┘
│ GATT pipe     §2 │          │ GATT pipe §2 · Control §6│
└──────────────────┘          └──────────────────────────┘
```

All multi-byte integers are **big-endian**. Reference implementations:
firmware in `firmware/src/`, client side in `hil/roguelock_hil/`.

---

## 1. Design choices

| Decision | Choice | Reason |
|---|---|---|
| Runner ↔ lock link | USB serial (UART, 115200 8N1) | Already wired for flashing; doesn't share the ESP32's single 2.4 GHz radio with BLE (Wi-Fi/BLE coexistence would add timing noise to the tests); allows a hardware reset (EN via RTS) between tests; doesn't expose a network management interface. |
| GATT usage | Opaque byte pipe | Keeps security and commands independent of GATT, so the stack could be carried over another transport (e.g. NFC/HCE). |
| Security layer | Interface with interchangeable implementations selected at runtime | Lets one firmware act as a correct lock or as a deliberately weak one, and lets the tests compare modes. |
| Default mode | AEAD (§4.3) | Easy to implement on every platform (CryptoKit, `javax.crypto`, PSA/mbedTLS). DTLS is offered as an alternative, but iOS has no DTLS API that works over a non-UDP transport. |
| Message format | Compact binary | Exchange logs stay readable in hex; trivial to parse on all sides. |

## 2. GATT byte pipe

| Item | UUID | Properties |
|---|---|---|
| Service | `9a7e0001-6f2b-4c1e-9b8a-526f67754c6b` | primary |
| RX (app → lock) | `9a7e0002-6f2b-4c1e-9b8a-526f67754c6b` | Write, Write Without Response |
| TX (lock → app) | `9a7e0003-6f2b-4c1e-9b8a-526f67754c6b` | Notify |

- The lock accepts **one connection at a time**; it stops advertising while
  connected and resumes on disconnect.
- Advertising packet: flags + complete 128-bit service UUID.
  Scan response: name `RogueLock` + manufacturer data
  `FF FF | proto_version | active_mode` (company ID 0xFFFF = test/unassigned).
  The advertised mode is informational only; an app must **not** select its
  security level from it (that would be a downgrade vector).
- An idle lock always advertises: a watchdog checks every 250 ms and restarts
  advertising if it stopped without a connection (reported as `gap`
  `adv_restart`). Controller modem sleep is disabled.
- The lock requests the maximum ATT MTU; both sides must work with the default
  MTU of 23.

## 3. Fragmentation

Each GATT write/notification is one fragment:

```
| hdr u8 | data[≤ ATT_MTU − 4] |

hdr bit 7  START  first fragment of a message
hdr bit 6  END    last fragment of a message
hdr 0..5   index  fragment number within the message, mod 64, starting at 0
```

- A message that fits in one fragment has `hdr = 0xC0`.
- The receiver drops the partial message and reports a link error if a
  fragment arrives out of order, a continuation arrives without START, or the
  message exceeds **1024 bytes**. A new START always restarts reassembly.
- A reassembled message is one **record** (§4).

## 4. Security layer (SecureChannel)

Every record starts with a content-type byte (values borrowed from TLS):

| Type | Name | Body |
|---|---|---|
| `0x15` | ALERT | `code u8`; sender closes the connection after it |
| `0x16` | HANDSHAKE | mode-specific |
| `0x17` | DATA | mode-specific; carries one lock-protocol message (§5) |

Alert codes: `0x01` handshake_failure, `0x02` decrypt_error, `0x03` replay,
`0x04` unexpected_message, `0x05` unsupported_mode, `0x06` internal_error.

Any alert is fatal: the lock sends it and disconnects. Session state is
discarded on disconnect; every connection starts a new session.

### 4.1 Interface

Lock side (`src/security/secure_channel.h`), one instance per connection:

```cpp
class SecureChannel {
  SecurityMode mode();
  void reset();                          // new connection
  bool established();
  RecvResult onRecord(const Bytes&);     // -> {none | app data | fatal}, records to reply
  bool seal(const Bytes& app, Bytes& record);
};
```

App side: `client_hello()`, `on_server_hello()`, `seal()`, `open()`
(`roguelock_hil/channels.py`). Mobile apps must offer the same split, so
the security mode is a build- or provisioning-time choice and never a
runtime negotiation driven by the peer.

| Mode | Id | Status |
|---|---|---|
| plaintext | 0 | implemented |
| **aead** (default) | 1 | implemented |
| dtls | 2 | specified, not implemented (answers `unsupported_mode`) |

### 4.2 Plaintext

No handshake. `DATA = 0x17 | message`. Any HANDSHAKE record is answered with
`unsupported_mode`.

### 4.3 AEAD — PSK-authenticated ECDHE + AES-128-GCM

Suite `0x01`: ECDH P-256, HKDF-SHA256, AES-128-GCM (16-byte tag), HMAC-SHA256.
`psk` is the device key shared between app and lock (§8).

```
app → lock  ClientHello     16 01 | suite u8 | app_pub[65] | app_random[16]        (84 B)
lock → app  ServerHello     16 02 | lock_pub[65] | lock_random[16] | lock_mac[32] (115 B)
app → lock  ClientFinished  16 03 | app_mac[32]                                     (34 B)
```

- `*_pub`: ephemeral, uncompressed SEC1 point (`04 | X | Y`), fresh per connection.
- `th = SHA-256(ClientHello record ‖ lock_pub ‖ lock_random)`
- `shared = ECDH(eph_priv, peer_pub)` (X coordinate, 32 B)
- `okm = HKDF-SHA256(salt = psk, ikm = shared, info = "roguelock/v1 aead" ‖ th, L = 96)`
- `k_a2l = okm[0:16]`, `k_l2a = okm[16:32]`, `fin_app = okm[32:64]`, `fin_lock = okm[64:96]`
- `lock_mac = HMAC(fin_lock, th)`, `app_mac = HMAC(fin_app, th)`

The app **must** verify `lock_mac` before sending ClientFinished: that's what
authenticates the lock (it proves knowledge of `psk`) and defeats an active MITM
on the unauthenticated ECDH. The lock verifies `app_mac`; on failure it sends
`handshake_failure`. Forward secrecy comes from the ephemeral keys.

DATA records after the handshake:

```
17 | ctr u32 | ciphertext | tag[16]
nonce = 00×8 ‖ ctr        AAD = 17 ‖ ctr        key = k_a2l or k_l2a by direction
```

- Each side keeps its own `ctr`, starting at 0, incremented per record; it
  never wraps (the session ends at 2³²−1).
- The receiver rejects `ctr ≤ last accepted ctr` with `replay`, and a failed
  tag with `decrypt_error`.
- DATA before the handshake completes, or a second ClientHello → `unexpected_message`.

### 4.4 DTLS (planned)

DTLS 1.2 via mbedTLS (`mbedtls_ssl_set_bio` with in-memory callbacks): one
transport message = one DTLS datagram (its first byte is the DTLS content
type, which uses the same values as above). Planned suite:
`TLS-ECDHE-PSK-WITH-AES-128-CBC-SHA256` (RFC 5489), with PSK identity = lock
model. Clients: BouncyCastle `DTLSClientProtocol` on Android, mbedTLS/wolfSSL
on iOS (Network.framework only does DTLS over UDP).

## 5. Lock protocol

```
| ver u8 | type u8 | seq u16 | len u16 | payload[len] |       ver = 1
```

- The app picks `seq` (incrementing). A response reuses the request's `seq`, its
  `type` is `request | 0x40`, and its payload starts with `status u8`.
- The lock sends unsolicited `EVENT` messages with its own `seq` counter.
- An unknown type or `ver ≠ 1` gets `status = unsupported`.

| Type | Name | Request payload | Response payload (after `status`) |
|---|---|---|---|
| `0x01` | GET_INFO | — | `proto u8 · fw[3] · modes u8 · active_mode u8 · lock_state u8 · model_len u8 · model` |
| `0x02` | GET_CHALLENGE | — | `nonce[16]` |
| `0x10` | UNLOCK | `user_id u16 · proof[32]` | `lock_state u8` |
| `0x11` | LOCK | `user_id u16 · proof[32]` | `lock_state u8` |
| `0x20` | GET_STATUS | — | `lock_state u8` |
| `0x80` | EVENT (lock → app) | — | `lock_state u8 · reason u8` (no status byte) |

`modes` is a bitmask of implemented security modes (bit *n* = mode id *n*).
`lock_state`: `0` locked, `1` unlocked. EVENT `reason`: `1` app, `2` control
(orchestrator).

Status codes: `0x00` ok, `0x01` denied, `0x02` bad_challenge,
`0x03` bad_request, `0x04` unsupported, `0xFF` internal_error.

### 5.1 Actuation (UNLOCK / LOCK)

```
proof = HMAC-SHA256(k_user, challenge[16] ‖ type u8 ‖ seq u16 ‖ user_id u16)
```

1. App: `GET_CHALLENGE` → `challenge`.
2. App: `UNLOCK` / `LOCK` with `user_id` and `proof`.
3. Lock checks, in order:
   - payload is 34 bytes, else `bad_request`;
   - a challenge was issued on this connection less than **30 s** ago, else
     `bad_challenge`;
   - it consumes the challenge (single-use, **even if the proof is wrong**);
   - `user_id` is known and `proof` verifies, else `denied`.
4. On success the lock changes state, answers `ok`, and **then** sends
   `EVENT`.

The proof binds the command, its sequence number and the user to a fresh
challenge, so a captured UNLOCK can't be replayed or turned into a LOCK, even in
plaintext mode. This lets the tests tell apart protection provided by the
channel (§4) and by the protocol (§5).

## 6. Serial control channel

UART 115200 8N1, newline-terminated lines. A line that starts with `{` is a
JSON frame; any other line is free-form firmware log (the orchestrator stores
it as a test artifact).

### 6.1 Requests and responses

```jsonc
→ {"id": 7, "cmd": "configure", "security": "plaintext", "flaws": ["reuse_challenge"]}
← {"id": 7, "ok": true}
← {"id": 8, "ok": false, "error": "unknown flaw"}
```

| cmd | Parameters | Response fields / effect |
|---|---|---|
| `ping` | — | `proto` |
| `reset` | — | responds, then software reboot (→ `boot` event) |
| `get_state` | — | `lock`, `security`, `flaws[]`, `connected`, `peer`, `session` (`none`/`handshake`/`established`), `users`, and diagnostics from the BLE stack: `advertising`, `stack_connections` |
| `configure` | `security?`: `plaintext`/`aead`/`dtls`; `flaws?`: string[] | omitted fields are kept; `flaws` replaces the whole set. Drops the current BLE connection; applies to the next one. |
| `set_psk` | `psk`: hex, 16–64 B | drops the current connection |
| `set_user` | `user_id`: 0–65535, `key`: hex, 16–64 B | adds or replaces a user |
| `clear_users` | — | removes every user |
| `set_lock` | `state`: `locked`/`unlocked` | sets the actuator (reason `control`) |
| `disconnect` | — | drops the current BLE connection |

The orchestrator normally uses a **hardware reset** (pulse EN through RTS)
between tests rather than `reset`, so the lock always starts from defaults even
if the firmware hangs.

### 6.2 Exchange log (events)

Every event has `evt` and `t` (ms since boot):

| evt | Fields | When |
|---|---|---|
| `boot` | `fw`, `proto`, `security` | after reset |
| `connect` / `disconnect` | `peer`, `security` / `reason` | BLE link up/down |
| `rec` | `dir` (`rx`/`tx`), `hex` | every record, as sent over the air |
| `session` | `state` (`established`/`failed`), `security` or `alert` | channel state change |
| `app` | `dir`, `type`, `seq`, `status?`, `hex` | every decrypted lock-protocol message |
| `lock` | `state`, `reason` | actuator change |
| `link_error` | `what` | fragmentation error |
| `gap` | `what` (`connect`/`disconnect`/`adv_complete`/`adv_restart`), `code` | raw BLE stack event: HCI status of a connection attempt, disconnect reason, or the advertising watchdog restarting advertising |

`rec` shows what an eavesdropper sees; `app` shows what the lock understood.
Comparing the two is the evidence the BLE-layer verdict is based on.

## 7. Scenarios and flaws

A test scenario = `security` mode + set of `flaws` + provisioned credentials.
By default all flaws are off and RogueLock behaves as the reference (correct)
lock.

| Flaw | Effect | App-side property it lets you test |
|---|---|---|
| `reuse_challenge` | challenge is not consumed and never expires | (lock self-test) replay of a captured UNLOCK succeeds |
| `skip_auth` | LOCK/UNLOCK accepted without a valid proof | (lock self-test) authorization bypass |
| `no_counter_check` | AEAD DATA records with stale counters accepted | (lock self-test) record-layer replay |

Planned scenarios that test the **app** (the lock misbehaves, and the app must
notice and abort): wrong PSK / impersonating lock (already possible with
`set_psk`), downgrade to plaintext (`configure security=plaintext` against an
app built for AEAD), replayed or reordered lock records, malformed or oversized
messages, and a lock that skips the challenge.

## 8. Credentials

Stored in RAM; any reboot restores the **development defaults**, which are
public and for testing only:

| Credential | Default |
|---|---|
| Device PSK (§4.3) | bytes `00 01 02 … 1f` (32 B) |
| User 1 key (§5.1) | bytes `20 21 22 … 3f` (32 B) |

A real deployment would provision both per device and keep them in secure storage
(Keychain/Keystore on the phone, encrypted NVS or a secure element on the lock).

## 9. Running

```sh
# firmware
cd roguelock && pio run -t upload

# offline protocol tests
cd hil && uv run pytest -m "not hil"

# HIL self-tests (RogueLock on USB + a BLE adapter on the runner)
ROGUELOCK_PORT=/dev/cu.usbserial-0001 uv run pytest -m hil
```
