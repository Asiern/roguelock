#pragma once

#include <memory>
#include <string>

#include "config.h"
#include "lock/lock.h"
#include "protocol/dispatcher.h"
#include "security/secure_channel.h"
#include "transport/ble_pipe.h"

// Wires the layers together:
//
//   BlePipe (bytes) -> SecureChannel (records) -> Dispatcher (commands) -> Lock
//
// and reports every step to the control channel as events so the orchestrator
// gets the exchange log (PROTOCOL.md §6.3).

namespace rl {

class Device : public BlePipe::Listener {
public:
  Device();

  void begin();
  void loop();

  // --- Control-channel API -------------------------------------------------
  void configure(SecurityMode mode, const Flaws &flaws);
  void setPsk(const Bytes &psk);
  void disconnect() { pipe_.disconnect(); }

  Lock &lock() { return lock_; }
  SecurityMode mode() const { return mode_; }
  const Flaws &flaws() const { return flaws_; }
  bool connected() const { return pipe_.connected(); }
  const BlePipe &pipe() const { return pipe_; }
  const std::string &peer() const { return peer_; }
  const char *sessionState() const;

  // --- BlePipe::Listener ---------------------------------------------------
  void onConnect(const std::string &peer) override;
  void onDisconnect(int reason) override;
  void onMessage(const Bytes &record) override;
  void onLinkError(const char *what) override;
  void onGapEvent(const char *what, int code) override;

private:
  void rebuildChannel();
  void sendRecord(const Bytes &record);
  void sendApp(const Message &msg);
  void flushEvents();

  Lock lock_;
  Flaws flaws_;
  SecurityMode mode_ = kDefaultMode;
  BlePipe pipe_;
  std::unique_ptr<SecureChannel> channel_;
  Dispatcher dispatcher_;
  std::string peer_;
  bool sessionReported_ = false;
  bool eventPending_ = false;
  LockReason pendingReason_ = LockReason::kControl;
};

} // namespace rl
