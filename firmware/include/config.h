#pragma once

#include <cstddef>
#include <cstdint>

namespace rl {

constexpr uint8_t kProtocolVersion = 1;
constexpr size_t kMaxMessage = 1024;
constexpr size_t kMaxControlLine = 1024;
constexpr uint32_t kChallengeTtlMs = 30000;

enum class SecurityMode : uint8_t {
  kPlaintext = 0,
  kAead = 1,
  kDtls = 2,
};

// These switches exist only for controlled test scenarios.
struct Flaws {
  bool reuseChallenge = false;
  bool skipAuth = false;
  bool noCounterCheck = false;
};

constexpr const char *kDeviceName = "RogueLock";
constexpr uint8_t kFwVersion[3] = {0, 1, 0};

// GATT byte pipe
constexpr const char *kServiceUuid = "9a7e0001-6f2b-4c1e-9b8a-526f67754c6b";
constexpr const char *kRxCharUuid = "9a7e0002-6f2b-4c1e-9b8a-526f67754c6b";
constexpr const char *kTxCharUuid = "9a7e0003-6f2b-4c1e-9b8a-526f67754c6b";
constexpr uint16_t kTestCompanyId = 0xFFFF;

// Bitmask advertised in GET_INFO: bit n set => SecurityMode n implemented.
constexpr uint8_t kImplementedModes =
    (1u << static_cast<uint8_t>(SecurityMode::kPlaintext)) |
    (1u << static_cast<uint8_t>(SecurityMode::kAead));

} // namespace rl