#include "lock.h"

namespace rl {

namespace {
bool validKey(ByteView key) {
  return key.data && key.size >= 16 && key.size <= 64;
}
} // namespace

Lock::Lock() : psk_(32) {
  std::vector<uint8_t> user(32);
  for (size_t i = 0; i < 32; ++i) {
    psk_[i] = static_cast<uint8_t>(i);
    user[i] = static_cast<uint8_t>(0x20 + i);
  }
  users_.emplace(1, std::move(user));
}

LockState Lock::state() const { return state_; }

void Lock::setState(LockState state, LockReason reason) {
  if (state_ == state) return;
  state_ = state;
  if (listener_) listener_(state, reason, listenerContext_);
}

void Lock::onChange(Listener listener, void *context) {
  listener_ = listener;
  listenerContext_ = context;
}

ByteView Lock::psk() const { return {psk_.data(), psk_.size()}; }

bool Lock::setPsk(ByteView key) {
  if (!validKey(key)) return false;
  psk_.assign(key.data, key.data + key.size);
  return true;
}

bool Lock::setUser(uint16_t userId, ByteView key) {
  if (!validKey(key)) return false;
  users_[userId].assign(key.data, key.data + key.size);
  return true;
}

bool Lock::userKey(uint16_t userId, ByteView &key) const {
  const auto it = users_.find(userId);
  if (it == users_.end()) {
    key = {nullptr, 0};
    return false;
  }
  key = {it->second.data(), it->second.size()};
  return true;
}

void Lock::clearUsers() { users_.clear(); }
size_t Lock::userCount() const { return users_.size(); }

} // namespace rl
