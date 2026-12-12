#pragma once

#include "bytes.h"

namespace rl {

enum class MessageType : uint8_t {
  kGetInfo = 0x01,
  kGetChallenge = 0x02,
  kUnlock = 0x10,
  kLock = 0x11,
  kGetStatus = 0x20,
  kEvent = 0x80,
};

enum class Status : uint8_t {
  kOk = 0x00,
  kDenied = 0x01,
  kBadChallenge = 0x02,
  kBadRequest = 0x03,
  kUnsupported = 0x04,
  kInternalError = 0xff,
};

constexpr uint8_t kResponseBit = 0x40;
constexpr size_t kMessageHeaderSize = 6;

struct Message {
  uint8_t version;
  uint8_t type;
  uint16_t sequence;
  ByteView payload;
};

// A decoded payload borrows its storage from the input buffer.
bool decodeMessage(ByteView input, Message &message);
bool encodeMessage(const Message &message, ByteBuffer &output);

} // namespace rl
