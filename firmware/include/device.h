#pragma once

#include "ble_pipe.h"
#include "dispatcher.h"
#include "lock.h"
#include "secure_channel.h"

namespace rl {

class Device : public BlePipe::Listener {
public:
  Device();
  int init();
  void poll();

  int configure(SecurityMode mode, const Flaws &flaws);
  bool setPsk(ByteView key);
  int disconnect();
  Lock &lock() { return lock_; }
  SecurityMode mode() const { return mode_; }
  const Flaws &flaws() const { return flaws_; }
  const BlePipe &pipe() const { return pipe_; }
  const char *sessionState() const;

  void onConnect(const char *peer) override;
  void onDisconnect(int reason) override;
  void onRecord(ByteView record) override;
  void onLinkError(const char *error) override;
  void onGapEvent(const char *event, int code) override;

private:
  static void lockChanged(LockState state, LockReason reason, void *context);
  bool sendRecord(ByteView record);
  bool sendMessage(const Message &message);
  void flushEvents();

  Lock lock_;
  Flaws flaws_{};
  SecurityMode mode_ = SecurityMode::kAead;
  BlePipe pipe_;
  SecureChannel channel_;
  Dispatcher dispatcher_;
  bool sessionReported_ = false;
  bool eventPending_ = false;
  bool disconnecting_ = false;
  LockReason eventReason_ = LockReason::kControl;
  uint16_t eventSequence_ = 0;
};

} // namespace rl
