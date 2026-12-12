#include "device.h"

#include <cerrno>
#include <string>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

namespace rl {
namespace {
const char *modeName(SecurityMode mode) {
  switch (mode) {
  case SecurityMode::kPlaintext: return "plaintext";
  case SecurityMode::kAead: return "aead";
  case SecurityMode::kDtls: return "dtls";
  }
  return "unknown";
}

const char *alertName(Alert alert) {
  switch (alert) {
  case Alert::kNone: return "none";
  case Alert::kHandshakeFailure: return "handshake_failure";
  case Alert::kDecryptError: return "decrypt_error";
  case Alert::kReplay: return "replay";
  case Alert::kUnexpectedMessage: return "unexpected_message";
  case Alert::kUnsupportedMode: return "unsupported_mode";
  case Alert::kInternalError: return "internal_error";
  }
  return "unknown";
}

const char *typeName(uint8_t type) {
  if (type == static_cast<uint8_t>(MessageType::kEvent)) return "EVENT";
  switch (type & ~kResponseBit) {
  case 0x01: return "GET_INFO";
  case 0x02: return "GET_CHALLENGE";
  case 0x10: return "UNLOCK";
  case 0x11: return "LOCK";
  case 0x20: return "GET_STATUS";
  }
  return "UNKNOWN";
}

const char *statusName(uint8_t status) {
  switch (static_cast<Status>(status)) {
  case Status::kOk: return "ok";
  case Status::kDenied: return "denied";
  case Status::kBadChallenge: return "bad_challenge";
  case Status::kBadRequest: return "bad_request";
  case Status::kUnsupported: return "unsupported";
  case Status::kInternalError: return "internal_error";
  }
  return "unknown";
}

std::string toHex(ByteView data) {
  static const char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(data.size * 2);
  for (size_t i = 0; i < data.size; ++i) {
    result.push_back(digits[data.data[i] >> 4]);
    result.push_back(digits[data.data[i] & 15]);
  }
  return result;
}

void recordEvent(const char *direction, ByteView record) {
  std::string hex = toHex(record);
  printk("{\"evt\":\"rec\",\"t\":%u,\"dir\":\"%s\",\"hex\":\"%s\"}\n",
         k_uptime_get_32(), direction, hex.c_str());
}

void appEvent(const char *direction, const Message &message, ByteView raw) {
  std::string hex = toHex(raw);
  if ((message.type & kResponseBit) &&
      message.type != static_cast<uint8_t>(MessageType::kEvent) && message.payload.size) {
    printk("{\"evt\":\"app\",\"t\":%u,\"dir\":\"%s\",\"type\":\"%s\","
           "\"seq\":%u,\"status\":\"%s\",\"hex\":\"%s\"}\n",
           k_uptime_get_32(), direction, typeName(message.type), message.sequence,
           statusName(message.payload.data[0]), hex.c_str());
  } else {
    printk("{\"evt\":\"app\",\"t\":%u,\"dir\":\"%s\",\"type\":\"%s\","
           "\"seq\":%u,\"hex\":\"%s\"}\n",
           k_uptime_get_32(), direction, typeName(message.type), message.sequence, hex.c_str());
  }
}
} // namespace

Device::Device() : dispatcher_(lock_, flaws_, mode_) {
  lock_.onChange(lockChanged, this);
}

int Device::init() {
  if (psa_crypto_init() != PSA_SUCCESS || !channel_.configure(mode_, lock_.psk(), flaws_))
    return -EIO;
  int error = pipe_.init(*this);
  if (error) return error;
  return pipe_.startAdvertising(mode_);
}

void Device::poll() {
  pipe_.poll();
  flushEvents();
}

int Device::configure(SecurityMode mode, const Flaws &flaws) {
  if (!channel_.configure(mode, lock_.psk(), flaws)) return -EINVAL;
  mode_ = mode;
  flaws_ = flaws;
  dispatcher_.reset();
  disconnecting_ = pipe_.connected();
  return pipe_.startAdvertising(mode_);
}

bool Device::setPsk(ByteView key) {
  if (!lock_.setPsk(key) || !channel_.configure(mode_, lock_.psk(), flaws_)) return false;
  dispatcher_.reset();
  return disconnect() == 0;
}

int Device::disconnect() {
  disconnecting_ = pipe_.connected();
  return pipe_.disconnect();
}

const char *Device::sessionState() const {
  if (!pipe_.connected()) return "none";
  return channel_.established() ? "established" : "handshake";
}

void Device::lockChanged(LockState state, LockReason reason, void *context) {
  Device *self = static_cast<Device *>(context);
  self->eventPending_ = true;
  self->eventReason_ = reason;
  printk("{\"evt\":\"lock\",\"t\":%u,\"state\":\"%s\",\"reason\":\"%s\"}\n",
         k_uptime_get_32(), state == LockState::kLocked ? "locked" : "unlocked",
         reason == LockReason::kApp ? "app" : "control");
}

void Device::onConnect(const char *peer) {
  disconnecting_ = false;
  channel_.reset();
  dispatcher_.reset();
  sessionReported_ = eventPending_ = false;
  printk("{\"evt\":\"connect\",\"t\":%u,\"peer\":\"%s\",\"security\":\"%s\"}\n",
         k_uptime_get_32(), peer, modeName(mode_));
}

void Device::onDisconnect(int reason) {
  printk("{\"evt\":\"disconnect\",\"t\":%u,\"peer\":\"%s\",\"reason\":%d}\n",
         k_uptime_get_32(), pipe_.peer(), reason);
  disconnecting_ = false;
  channel_.reset();
  dispatcher_.reset();
  eventPending_ = false;
}

void Device::onLinkError(const char *error) {
  printk("{\"evt\":\"link_error\",\"t\":%u,\"what\":\"%s\"}\n",
         k_uptime_get_32(), error);
}

void Device::onGapEvent(const char *event, int code) {
  printk("{\"evt\":\"gap\",\"t\":%u,\"what\":\"%s\",\"code\":%d}\n",
         k_uptime_get_32(), event, code);
}

bool Device::sendRecord(ByteView record) {
  recordEvent("tx", record);
  const int error = pipe_.send(record);
  if (error) {
    printk("RogueLock: send failed (%d)\n", error);
    disconnect();
    return false;
  }
  return true;
}

bool Device::sendMessage(const Message &message) {
  uint8_t rawStorage[kMaxMessage], recordStorage[kMaxMessage];
  ByteBuffer raw{rawStorage, 0, sizeof(rawStorage)};
  ByteBuffer record{recordStorage, 0, sizeof(recordStorage)};
  if (!encodeMessage(message, raw)) return false;
  appEvent("tx", message, {raw.data, raw.size});
  if (!channel_.seal({raw.data, raw.size}, record)) return false;
  return sendRecord({record.data, record.size});
}

void Device::onRecord(ByteView record) {
  if (disconnecting_) return;
  recordEvent("rx", record);
  uint8_t replyStorage[kMaxMessage], appStorage[kMaxMessage];
  ByteBuffer reply{replyStorage, 0, sizeof(replyStorage)};
  ByteBuffer app{appStorage, 0, sizeof(appStorage)};
  RecordResult result = channel_.onRecord(record, reply, app);
  if (reply.size && !sendRecord({reply.data, reply.size})) return;
  if (result.kind == RecordResult::Kind::kFatal) {
    printk("{\"evt\":\"session\",\"t\":%u,\"state\":\"failed\",\"alert\":\"%s\"}\n",
           k_uptime_get_32(), alertName(result.alert));
    if (reply.size) k_sleep(K_MSEC(50));
    disconnect();
    return;
  }
  if (!sessionReported_ && channel_.established()) {
    sessionReported_ = true;
    printk("{\"evt\":\"session\",\"t\":%u,\"state\":\"established\","
           "\"security\":\"%s\"}\n", k_uptime_get_32(), modeName(mode_));
  }
  if (result.kind != RecordResult::Kind::kApplication) return;
  Message request{}, response{};
  if (!decodeMessage({app.data, app.size}, request)) {
    std::string hex = toHex({app.data, app.size});
    printk("{\"evt\":\"app\",\"t\":%u,\"dir\":\"rx\",\"type\":\"MALFORMED\","
           "\"hex\":\"%s\"}\n", k_uptime_get_32(), hex.c_str());
    return;
  }
  appEvent("rx", request, {app.data, app.size});
  if (dispatcher_.dispatch(request, response) != 0 || !sendMessage(response)) {
    printk("RogueLock: failed to process request\n");
    disconnect();
  }
}

void Device::flushEvents() {
  if (!eventPending_) return;
  eventPending_ = false;
  if (!pipe_.connected() || disconnecting_ || !channel_.established()) return;
  const uint8_t payload[] = {static_cast<uint8_t>(lock_.state()),
                             static_cast<uint8_t>(eventReason_)};
  Message event{kProtocolVersion, static_cast<uint8_t>(MessageType::kEvent),
                eventSequence_++, {payload, sizeof(payload)}};
  if (!sendMessage(event)) {
    printk("RogueLock: failed to send lock event\n");
    disconnect();
  }
}

} // namespace rl
