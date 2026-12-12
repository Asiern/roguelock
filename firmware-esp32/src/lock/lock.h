#pragma once

#include <functional>
#include <map>

#include "common/bytes.h"

// Emulated lock: actuator state and provisioned credentials. Credentials live
// in RAM only; a reset restores the development defaults (PROTOCOL.md §8).

namespace rl {

enum class LockState : uint8_t { kLocked = 0x00, kUnlocked = 0x01 };
enum class LockReason : uint8_t { kApp = 0x01, kControl = 0x02 };

const char *lockStateName(LockState s);
bool lockStateFromName(const char *name, LockState &out);

class Lock {
public:
  using Listener = std::function<void(LockState, LockReason)>;

  Lock();

  LockState state() const { return state_; }
  void set(LockState s, LockReason why);
  void onChange(Listener l) { listener_ = std::move(l); }

  const Bytes &psk() const { return psk_; }
  void setPsk(const Bytes &psk) { psk_ = psk; }

  // Returns nullptr if the user is unknown.
  const Bytes *userKey(uint16_t userId) const;
  void setUser(uint16_t userId, const Bytes &key) { users_[userId] = key; }
  void clearUsers() { users_.clear(); }
  size_t userCount() const { return users_.size(); }

private:
  LockState state_ = LockState::kLocked;
  Listener listener_;
  Bytes psk_;
  std::map<uint16_t, Bytes> users_;
};

} // namespace rl
