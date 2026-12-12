#include "protocol/messages.h"

namespace rl {

const char *msgTypeName(uint8_t type) {
  switch (type & ~kResponseBit) {
  case kGetInfo: return "GET_INFO";
  case kGetChallenge: return "GET_CHALLENGE";
  case kUnlock: return "UNLOCK";
  case kLock: return "LOCK";
  case kGetStatus: return "GET_STATUS";
  }
  if (type == kEvent) return "EVENT";
  return "UNKNOWN";
}

const char *statusName(Status s) {
  switch (s) {
  case Status::kOk: return "ok";
  case Status::kDenied: return "denied";
  case Status::kBadChallenge: return "bad_challenge";
  case Status::kBadRequest: return "bad_request";
  case Status::kUnsupported: return "unsupported";
  case Status::kInternalError: return "internal_error";
  }
  return "unknown";
}

bool decode(const Bytes &raw, Message &out) {
  if (raw.size() < kHeaderLen) return false;
  const uint16_t len = getU16(raw.data() + 4);
  if (raw.size() != kHeaderLen + len) return false;
  out.version = raw[0];
  out.type = raw[1];
  out.seq = getU16(raw.data() + 2);
  out.payload.assign(raw.begin() + kHeaderLen, raw.end());
  return true;
}

Bytes encode(const Message &msg) {
  Bytes b;
  b.reserve(kHeaderLen + msg.payload.size());
  b.push_back(msg.version);
  b.push_back(msg.type);
  putU16(b, msg.seq);
  putU16(b, static_cast<uint16_t>(msg.payload.size()));
  append(b, msg.payload.data(), msg.payload.size());
  return b;
}

} // namespace rl
