#pragma once

#include "config.h"
#include "lock/lock.h"
#include "protocol/messages.h"

// Executes lock-protocol commands for one BLE connection (PROTOCOL.md §5).
// Holds the per-connection challenge; reset() on every new connection.

namespace rl {

class Dispatcher {
public:
  Dispatcher(Lock &lock, const Flaws &flaws, const SecurityMode &mode)
      : lock_(lock), flaws_(flaws), mode_(mode) {}

  void reset();

  // Handles one request. Returns false if no response must be sent (the
  // message could not even be parsed into a header).
  bool handle(const Message &req, Message &resp);

  // Builds an unsolicited EVENT message for a lock state change.
  Message event(LockState s, LockReason why);

private:
  Status getInfo(Bytes &out);
  Status getChallenge(Bytes &out);
  Status actuate(const Message &req, LockState target, Bytes &out);

  Lock &lock_;
  const Flaws &flaws_;
  const SecurityMode &mode_;
  uint8_t challenge_[16] = {};
  bool challengeValid_ = false;
  uint32_t challengeAt_ = 0;
  uint16_t eventSeq_ = 0;
};

} // namespace rl
