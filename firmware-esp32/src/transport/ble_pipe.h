#pragma once

#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>

#include <string>

#include "common/bytes.h"
#include "config.h"
#include "transport/fragmenter.h"

class NimBLEServer;
class NimBLECharacteristic;

// GATT byte pipe (PROTOCOL.md §2-3): one service with an RX characteristic
// (central writes) and a TX characteristic (peripheral notifies). It carries
// opaque transport messages and knows nothing about security or commands.
//
// NimBLE callbacks run on the NimBLE host task; they only enqueue. poll(),
// called from loop(), drains the queue and invokes the listener, so all
// higher layers run single-threaded on the Arduino loop task.

namespace rl {

class BlePipe {
public:
  class Listener {
  public:
    virtual ~Listener() = default;
    virtual void onConnect(const std::string &peer) = 0;
    virtual void onDisconnect(int reason) = 0;
    virtual void onMessage(const Bytes &msg) = 0;
    virtual void onLinkError(const char *what) = 0;
    // Raw GAP event (diagnostics): connect status, disconnect reason, ...
    virtual void onGapEvent(const char *what, int code) = 0;
  };

  void begin(Listener *listener);
  void poll();

  bool connected() const { return conn_ != kNoConn; }
  // Diagnostics straight from NimBLE (may disagree with connected()).
  bool advertising() const;
  uint8_t stackConnections() const;
  bool send(const Bytes &msg);
  void disconnect();

  // Updates the advertised manufacturer data (protocol version + active mode).
  void setAdvertisedMode(SecurityMode mode);

  // Called from NimBLE callbacks (host task). Not for application use.
  struct Event;
  void enqueue(const Event &ev);

private:
  static constexpr uint16_t kNoConn = 0xffff;

  Listener *listener_ = nullptr;
  QueueHandle_t queue_ = nullptr;
  NimBLEServer *server_ = nullptr;
  NimBLECharacteristic *tx_ = nullptr;
  uint16_t conn_ = kNoConn;
  uint32_t lastAdvCheck_ = 0;
  Reassembler reasm_{kMaxMessage};
};

} // namespace rl
