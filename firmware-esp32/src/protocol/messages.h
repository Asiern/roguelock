#pragma once

#include "common/bytes.h"

// Lock protocol message format (PROTOCOL.md §5):
//
//   ver u8 | type u8 | seq u16 | len u16 | payload[len]      (big-endian)
//
// A response reuses the request's seq; its type is the request type | 0x40
// and its payload starts with a Status byte.

namespace rl {

enum MsgType : uint8_t {
  kGetInfo = 0x01,
  kGetChallenge = 0x02,
  kUnlock = 0x10,
  kLock = 0x11,
  kGetStatus = 0x20,
  kEvent = 0x80,
};

constexpr uint8_t kResponseBit = 0x40;
constexpr size_t kHeaderLen = 6;

enum class Status : uint8_t {
  kOk = 0x00,
  kDenied = 0x01,
  kBadChallenge = 0x02,
  kBadRequest = 0x03,
  kUnsupported = 0x04,
  kInternalError = 0xff,
};

const char *msgTypeName(uint8_t type);
const char *statusName(Status s);

struct Message {
  uint8_t version = 0;
  uint8_t type = 0;
  uint16_t seq = 0;
  Bytes payload;
};

// Returns false if the buffer is not exactly one well-formed message.
bool decode(const Bytes &raw, Message &out);
Bytes encode(const Message &msg);

} // namespace rl
