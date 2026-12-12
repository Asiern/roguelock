#pragma once

#include <stddef.h>
#include <stdint.h>

// Constants shared by every RogueLock module. Wire-level values must match
// PROTOCOL.md and tools/hil/roguelock_hil/constants.py.

namespace rl {

constexpr const char *kDeviceName = "RogueLock";
constexpr const char *kModel = "RogueLock-ESP32";
constexpr uint8_t kFwVersion[3] = {0, 1, 0};
constexpr uint8_t kProtocolVersion = 1;

// GATT byte pipe (PROTOCOL.md §2).
constexpr const char *kServiceUuid = "9a7e0001-6f2b-4c1e-9b8a-526f67754c6b";
constexpr const char *kRxCharUuid = "9a7e0002-6f2b-4c1e-9b8a-526f67754c6b";
constexpr const char *kTxCharUuid = "9a7e0003-6f2b-4c1e-9b8a-526f67754c6b";
constexpr uint16_t kTestCompanyId = 0xFFFF;

// Largest reassembled transport message accepted (PROTOCOL.md §3).
constexpr size_t kMaxMessage = 1024;

// Lifetime of a GET_CHALLENGE nonce (PROTOCOL.md §5.3).
constexpr uint32_t kChallengeTtlMs = 30000;

// Serial control channel (PROTOCOL.md §6).
constexpr uint32_t kSerialBaud = 115200;
constexpr size_t kMaxControlLine = 1024;

enum class SecurityMode : uint8_t {
  kPlaintext = 0,
  kAead = 1,
  kDtls = 2,
};

// Bitmask advertised in GET_INFO: bit n set => SecurityMode n implemented.
constexpr uint8_t kImplementedModes =
    (1u << static_cast<uint8_t>(SecurityMode::kPlaintext)) |
    (1u << static_cast<uint8_t>(SecurityMode::kAead));

constexpr SecurityMode kDefaultMode = SecurityMode::kAead;

const char *modeName(SecurityMode m);
bool modeFromName(const char *name, SecurityMode &out);

// Deliberate weaknesses the orchestrator can switch on to build test
// scenarios (PROTOCOL.md §7). All off by default: a default RogueLock is the
// reference (correct) lock.
struct Flaws {
  bool reuseChallenge = false; // challenge is not consumed and never expires
  bool skipAuth = false;       // LOCK/UNLOCK accepted without a valid proof
  bool noCounterCheck = false; // AEAD records with stale counters accepted
};

} // namespace rl
