#include "lock/lock.h"

#include <string.h>

namespace rl {

namespace {

// Development-only credentials (PROTOCOL.md §8). Never reuse outside tests.
Bytes sequence(uint8_t start, size_t n) {
  Bytes b(n);
  for (size_t i = 0; i < n; ++i) b[i] = static_cast<uint8_t>(start + i);
  return b;
}

constexpr uint16_t kDevUserId = 1;

} // namespace

const char *lockStateName(LockState s) {
  return s == LockState::kUnlocked ? "unlocked" : "locked";
}

bool lockStateFromName(const char *name, LockState &out) {
  if (!name) return false;
  if (strcmp(name, "locked") == 0) out = LockState::kLocked;
  else if (strcmp(name, "unlocked") == 0) out = LockState::kUnlocked;
  else return false;
  return true;
}

Lock::Lock() : psk_(sequence(0x00, 32)) { users_[kDevUserId] = sequence(0x20, 32); }

void Lock::set(LockState s, LockReason why) {
  if (s == state_) return;
  state_ = s;
  if (listener_) listener_(s, why);
}

const Bytes *Lock::userKey(uint16_t userId) const {
  auto it = users_.find(userId);
  return it == users_.end() ? nullptr : &it->second;
}

} // namespace rl
