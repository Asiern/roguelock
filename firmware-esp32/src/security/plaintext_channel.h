#pragma once

#include "security/secure_channel.h"

// No protection: DATA records carry the lock-protocol message in clear
// (PROTOCOL.md §4.2). Baseline for the tests and for downgrade scenarios.

namespace rl {

class PlaintextChannel : public SecureChannel {
public:
  SecurityMode mode() const override { return SecurityMode::kPlaintext; }
  void reset() override {}
  bool established() const override { return true; }
  RecvResult onRecord(const Bytes &record) override;
  bool seal(const Bytes &app, Bytes &record) override;
};

} // namespace rl
