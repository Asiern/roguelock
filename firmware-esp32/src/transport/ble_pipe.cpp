#include "transport/ble_pipe.h"

#include <Arduino.h>
#include <NimBLEDevice.h>
#include <esp_bt.h>

namespace rl {

struct BlePipe::Event {
  enum Kind : uint8_t { kConnect, kDisconnect, kFragment, kGap } kind;
  uint16_t conn;
  int reason;
  char peer[18];
  Bytes *data; // heap-allocated for kFragment; freed by poll()
};

namespace {

// Mirrors connection-level GAP events into the pipe's queue so that failed
// connection attempts (which never reach onConnect) show up in the log.
int gapListener(ble_gap_event *gap, void *arg) {
  BlePipe::Event ev{};
  ev.kind = BlePipe::Event::kGap;
  switch (gap->type) {
  case BLE_GAP_EVENT_CONNECT:
    ev.conn = BLE_GAP_EVENT_CONNECT;
    ev.reason = gap->connect.status;
    break;
  case BLE_GAP_EVENT_DISCONNECT:
    ev.conn = BLE_GAP_EVENT_DISCONNECT;
    ev.reason = gap->disconnect.reason;
    break;
  case BLE_GAP_EVENT_ADV_COMPLETE:
    ev.conn = BLE_GAP_EVENT_ADV_COMPLETE;
    ev.reason = gap->adv_complete.reason;
    break;
  default:
    return 0;
  }
  static_cast<BlePipe *>(arg)->enqueue(ev);
  return 0;
}

class ServerCallbacks : public NimBLEServerCallbacks {
public:
  explicit ServerCallbacks(BlePipe *pipe) : pipe_(pipe) {}

  void onConnect(NimBLEServer *, NimBLEConnInfo &info) override {
    BlePipe::Event ev{};
    ev.kind = BlePipe::Event::kConnect;
    ev.conn = info.getConnHandle();
    std::string addr = info.getAddress().toString();
    strncpy(ev.peer, addr.c_str(), sizeof(ev.peer) - 1);
    pipe_->enqueue(ev);
  }

  void onDisconnect(NimBLEServer *, NimBLEConnInfo &info, int reason) override {
    BlePipe::Event ev{};
    ev.kind = BlePipe::Event::kDisconnect;
    ev.conn = info.getConnHandle();
    ev.reason = reason;
    pipe_->enqueue(ev);
  }

private:
  BlePipe *pipe_;
};

class RxCallbacks : public NimBLECharacteristicCallbacks {
public:
  explicit RxCallbacks(BlePipe *pipe) : pipe_(pipe) {}

  void onWrite(NimBLECharacteristic *chr, NimBLEConnInfo &info) override {
    const NimBLEAttValue &v = chr->getValue();
    BlePipe::Event ev{};
    ev.kind = BlePipe::Event::kFragment;
    ev.conn = info.getConnHandle();
    ev.data = new Bytes(v.data(), v.data() + v.size());
    pipe_->enqueue(ev);
  }

private:
  BlePipe *pipe_;
};

} // namespace

void BlePipe::enqueue(const Event &ev) {
  if (xQueueSend(queue_, &ev, 0) != pdTRUE) delete ev.data; // drop on overflow
}

void BlePipe::begin(Listener *listener) {
  listener_ = listener;
  queue_ = xQueueCreate(32, sizeof(Event));

  NimBLEDevice::init(kDeviceName);
  NimBLEDevice::setMTU(BLE_ATT_MTU_MAX);
  // Controller modem sleep makes the ESP32 intermittently miss connection
  // requests between advertising events. The lock is mains-powered.
  esp_bt_sleep_disable();
  NimBLEDevice::setPower(9); // dBm, maximum on ESP32 (default +3)
  NimBLEDevice::setCustomGapHandler(gapListener, this);

  server_ = NimBLEDevice::createServer();
  server_->setCallbacks(new ServerCallbacks(this));
  server_->advertiseOnDisconnect(true);

  NimBLEService *svc = server_->createService(kServiceUuid);
  NimBLECharacteristic *rx = svc->createCharacteristic(
      kRxCharUuid, NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR);
  rx->setCallbacks(new RxCallbacks(this));
  tx_ = svc->createCharacteristic(kTxCharUuid, NIMBLE_PROPERTY::NOTIFY);
  server_->start();
}

void BlePipe::setAdvertisedMode(SecurityMode mode) {
  NimBLEAdvertising *adv = NimBLEDevice::getAdvertising();
  adv->stop();

  // Primary packet: flags + 128-bit service UUID (21 of 31 bytes).
  NimBLEAdvertisementData data;
  data.setFlags(BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP);
  data.setCompleteServices(NimBLEUUID(kServiceUuid));

  // Scan response: name + manufacturer data (company, proto version, mode).
  NimBLEAdvertisementData scan;
  scan.setName(kDeviceName);
  const uint8_t mfg[] = {static_cast<uint8_t>(kTestCompanyId),
                         static_cast<uint8_t>(kTestCompanyId >> 8),
                         kProtocolVersion, static_cast<uint8_t>(mode)};
  scan.setManufacturerData(mfg, sizeof(mfg));

  adv->setAdvertisementData(data);
  adv->setScanResponseData(scan);
  // Fast advertising (20-40 ms, units of 0.625 ms) so the runner finds the
  // lock quickly after every reset. Fine for a mains-powered test fixture.
  adv->setMinInterval(32);
  adv->setMaxInterval(64);
  if (!connected()) adv->start();
}

void BlePipe::poll() {
  // Watchdog: an idle lock must always be advertising.
  if (millis() - lastAdvCheck_ >= 250) {
    lastAdvCheck_ = millis();
    if (!connected() && server_->getConnectedCount() == 0 && !advertising()) {
      listener_->onGapEvent("adv_restart", 0);
      NimBLEDevice::getAdvertising()->start();
    }
  }

  Event ev;
  while (xQueueReceive(queue_, &ev, 0) == pdTRUE) {
    switch (ev.kind) {
    case Event::kConnect:
      conn_ = ev.conn;
      reasm_.reset();
      listener_->onConnect(ev.peer);
      break;
    case Event::kDisconnect:
      if (ev.conn == conn_) {
        conn_ = kNoConn;
        reasm_.reset();
        listener_->onDisconnect(ev.reason);
      }
      break;
    case Event::kFragment: {
      if (ev.conn == conn_) {
        Bytes msg;
        const char *err = nullptr;
        switch (reasm_.feed(ev.data->data(), ev.data->size(), msg, err)) {
        case Reassembler::Result::kComplete: listener_->onMessage(msg); break;
        case Reassembler::Result::kError: listener_->onLinkError(err); break;
        case Reassembler::Result::kIncomplete: break;
        }
      }
      delete ev.data;
      break;
    }
    case Event::kGap: {
      const char *what = ev.conn == BLE_GAP_EVENT_CONNECT      ? "connect"
                         : ev.conn == BLE_GAP_EVENT_DISCONNECT ? "disconnect"
                                                               : "adv_complete";
      listener_->onGapEvent(what, ev.reason);
      break;
    }
    }
  }
}

bool BlePipe::send(const Bytes &msg) {
  if (!connected()) return false;
  uint16_t mtu = server_->getPeerMTU(conn_);
  if (mtu < BLE_ATT_MTU_DFLT) mtu = BLE_ATT_MTU_DFLT;
  for (const Bytes &f : fragment(msg, mtu - 3)) {
    if (!tx_->notify(f.data(), f.size(), conn_)) return false;
  }
  return true;
}

bool BlePipe::advertising() const {
  return NimBLEDevice::getAdvertising()->isAdvertising();
}

uint8_t BlePipe::stackConnections() const {
  return server_ ? server_->getConnectedCount() : 0;
}

void BlePipe::disconnect() {
  if (connected()) server_->disconnect(conn_);
}

} // namespace rl
