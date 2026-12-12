#include "ble_pipe.h"

#include <cerrno>
#include <cstring>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>

extern "C" const struct bt_gatt_attr *rl_notify_attribute(void);

namespace {
enum class EventType : uint8_t { kConnect, kDisconnect, kWrite };
struct Event {
  EventType type;
  bt_conn *connection;
  uint16_t length;
  uint8_t code;
  uint8_t data[CONFIG_BT_L2CAP_TX_MTU];
};
K_MSGQ_DEFINE(events, sizeof(Event), 32, 4);
atomic_t overflow;
rl::BlePipe *instance;

bool queueEvent(Event &event) {
  event.connection = bt_conn_ref(event.connection);
  if (k_msgq_put(&events, &event, K_NO_WAIT) != 0) {
    atomic_set(&overflow, 1);
    if (event.type == EventType::kWrite ||
        (event.type == EventType::kConnect && event.code == 0))
      bt_conn_disconnect(event.connection, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
    bt_conn_unref(event.connection);
    return false;
  }
  return true;
}

void onConnected(bt_conn *connection, uint8_t error) {
  Event event{};
  event.type = EventType::kConnect;
  event.connection = connection;
  event.code = error;
  queueEvent(event);
}

void onDisconnected(bt_conn *connection, uint8_t reason) {
  Event event{};
  event.type = EventType::kDisconnect;
  event.connection = connection;
  event.code = reason;
  queueEvent(event);
}

bt_conn_cb callbacks{};
const uint8_t serviceUuid[] = {
    BT_UUID_128_ENCODE(0x9a7e0001, 0x6f2b, 0x4c1e, 0x9b8a, 0x526f67754c6b)};
} // namespace

extern "C" int rl_ble_receive(struct bt_conn *connection, const void *data, uint16_t length) {
  if (!instance || !data || length > CONFIG_BT_L2CAP_TX_MTU) return -EINVAL;
  Event event{};
  event.type = EventType::kWrite;
  event.connection = connection;
  event.length = length;
  std::memcpy(event.data, data, length);
  return queueEvent(event) ? 0 : -ENOBUFS;
}

namespace rl {

int BlePipe::init(Listener &listener) {
  if (instance) return -EALREADY;
  int error = bt_enable(nullptr);
  if (error) return error;
  listener_ = &listener;
  instance = this;
  callbacks.connected = onConnected;
  callbacks.disconnected = onDisconnected;
  bt_conn_cb_register(&callbacks);
  return 0;
}

int BlePipe::startAdvertising(SecurityMode mode) {
  mode_ = mode;
  if (connection_) return disconnect();
  if (advertising_) {
    const int error = bt_le_adv_stop();
    if (error && error != -EALREADY) return error;
    advertising_ = false;
  }
  const uint8_t flags = BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR;
  const uint8_t manufacturer[] = {0xff, 0xff, kProtocolVersion,
                                  static_cast<uint8_t>(mode_)};
  const bt_data advertising[] = {
      {BT_DATA_FLAGS, sizeof(flags), &flags},
      {BT_DATA_UUID128_ALL, sizeof(serviceUuid), serviceUuid},
  };
  const bt_data scan[] = {
      {BT_DATA_NAME_COMPLETE, sizeof("RogueLock") - 1,
       reinterpret_cast<const uint8_t *>(kDeviceName)},
      {BT_DATA_MANUFACTURER_DATA, sizeof(manufacturer), manufacturer},
  };
  const int error = bt_le_adv_start(BT_LE_ADV_CONN_FAST_1, advertising,
                                    ARRAY_SIZE(advertising), scan, ARRAY_SIZE(scan));
  if (!error) advertising_ = true;
  return error;
}

int BlePipe::send(ByteView record) {
  if (!connection_) return -ENOTCONN;
  if (!bt_gatt_is_subscribed(connection_, rl_notify_attribute(), BT_GATT_CCC_NOTIFY))
    return -EACCES;
  uint8_t storage[CONFIG_BT_L2CAP_TX_MTU];
  ByteBuffer fragment{storage, 0, sizeof(storage)};
  size_t offset = 0;
  uint8_t index = 0;
  do {
    size_t next = 0;
    if (!encodeFragment(record, bt_gatt_get_mtu(connection_), offset, index, fragment, next))
      return -EMSGSIZE;
    int error = bt_gatt_notify(connection_, rl_notify_attribute(), storage, fragment.size);
    if (error) return error;
    offset = next;
    ++index;
  } while (offset < record.size);
  return 0;
}

int BlePipe::disconnect() {
  if (!connection_) return 0;
  const int error = bt_conn_disconnect(connection_, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
  if (error) listener_->onGapEvent("disconnect_request", error);
  return error;
}

void BlePipe::poll() {
  Event event{};
  while (k_msgq_get(&events, &event, K_NO_WAIT) == 0) {
    if (event.type == EventType::kConnect) {
      listener_->onGapEvent("connect", event.code);
      advertising_ = false;
      if (event.code == 0 && !connection_) {
        connection_ = bt_conn_ref(event.connection);
        bt_addr_le_to_str(bt_conn_get_dst(connection_), peer_, sizeof(peer_));
        fragments_.reset();
        listener_->onConnect(peer_);
      }
    } else if (event.type == EventType::kDisconnect) {
      listener_->onGapEvent("disconnect", event.code);
      if (event.connection == connection_) {
        listener_->onDisconnect(event.code);
        bt_conn_unref(connection_);
        connection_ = nullptr;
        peer_[0] = '\0';
        fragments_.reset();
        advertising_ = false;
        recovering_ = false;
      }
    } else if (event.connection == connection_) {
      ByteView record{};
      const char *error = nullptr;
      const auto result = fragments_.feed({event.data, event.length}, record, error);
      if (result == Fragmenter::Result::kComplete) listener_->onRecord(record);
      else if (result == Fragmenter::Result::kError) listener_->onLinkError(error);
    }
    bt_conn_unref(event.connection);
  }
  if (atomic_cas(&overflow, 1, 0)) {
    listener_->onLinkError("BLE event queue overflow");
    recovering_ = true;
    if (connection_) (void)disconnect();
  }
  if (recovering_ && connection_) {
    bt_conn_info info{};
    if (bt_conn_get_info(connection_, &info) == 0 &&
        info.state == BT_CONN_STATE_DISCONNECTED) {
      listener_->onDisconnect(BT_HCI_ERR_UNSPECIFIED);
      bt_conn_unref(connection_);
      connection_ = nullptr;
      peer_[0] = '\0';
      fragments_.reset();
      advertising_ = false;
      recovering_ = false;
    }
  } else if (recovering_ && !connection_) {
    recovering_ = false;
    advertising_ = false;
  }
  const int64_t now = k_uptime_get();
  if (!connection_ && !advertising_ && now - lastAdvertisingCheck_ >= 250) {
    lastAdvertisingCheck_ = now;
    const int error = startAdvertising(mode_);
    listener_->onGapEvent("adv_restart", error);
  }
}

} // namespace rl
