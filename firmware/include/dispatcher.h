#pragma once

#include "config.h"
#include "lock.h"
#include "messages.h"

namespace rl {

class Dispatcher {
public:
  Dispatcher(Lock &lock, const Flaws &flaws, const SecurityMode &mode)
      : lock_(lock), flaws_(flaws), mode_(mode) {}
  void reset();
  // The response payload is owned by this dispatcher until the next call.
  int dispatch(const Message &request, Message &response);

private:
  Status actuate(const Message &request, LockState target);
  Lock &lock_;
  const Flaws &flaws_;
  const SecurityMode &mode_;
  uint8_t challenge_[16]{};
  bool challengeValid_ = false;
  int64_t challengeAt_ = 0;
  uint8_t response_[128]{};
};

} // namespace rl
