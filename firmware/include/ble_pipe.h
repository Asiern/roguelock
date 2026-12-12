#pragma once

#include "bytes.h"
#include "config.h"
#include "fragmenter.h"

struct bt_conn;

namespace rl {

class BlePipe {
public:
  class Listener {
  public:
    virtual ~Listener() = default;
    virtual void onConnect(const char *peer) = 0;
    virtual void onDisconnect(int reason) = 0;
    virtual void onRecord(ByteView record) = 0;
    virtual void onLinkError(const char *error) = 0;
    virtual void onGapEvent(const char *event, int code) = 0;
  };

  int init(Listener &listener);
  int startAdvertising(SecurityMode mode);
  int send(ByteView record);
  int disconnect();
  void poll();
  bool connected() const { return connection_ != nullptr; }
  bool advertising() const { return advertising_; }
  const char *peer() const { return peer_; }

private:
  Listener *listener_ = nullptr;
  bt_conn *connection_ = nullptr;
  Fragmenter fragments_;
  SecurityMode mode_ = SecurityMode::kAead;
  bool advertising_ = false;
  bool recovering_ = false;
  int64_t lastAdvertisingCheck_ = 0;
  char peer_[32]{};
};

} // namespace rl
