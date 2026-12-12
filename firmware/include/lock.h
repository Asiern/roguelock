#pragma once

#include <cstdint>
#include <map>
#include <vector>

#include "bytes.h"

namespace rl {

enum class LockState : uint8_t { kLocked = 0, kUnlocked = 1 };
enum class LockReason : uint8_t { kApp = 1, kControl = 2 };

class Lock {
public:
  using Listener = void (*)(LockState, LockReason, void *);

  Lock();
  LockState state() const;
  void setState(LockState state, LockReason reason);
  void onChange(Listener listener, void *context);

  ByteView psk() const;
  bool setPsk(ByteView key);
  bool setUser(uint16_t userId, ByteView key);
  bool userKey(uint16_t userId, ByteView &key) const;
  void clearUsers();
  size_t userCount() const;

private:
  LockState state_ = LockState::kLocked;
  Listener listener_ = nullptr;
  void *listenerContext_ = nullptr;
  std::vector<uint8_t> psk_;
  std::map<uint16_t, std::vector<uint8_t>> users_;
};

} // namespace rl
