#pragma once

#include "common/bytes.h"

// Splits transport messages into GATT-sized fragments and reassembles them
// (PROTOCOL.md §3). Each fragment starts with one header byte:
//
//   bit 7  START  first fragment of a message
//   bit 6  END    last fragment of a message
//   bits 0-5      fragment index within the message (mod 64)

namespace rl {

constexpr uint8_t kFragStart = 0x80;
constexpr uint8_t kFragEnd = 0x40;
constexpr uint8_t kFragIndexMask = 0x3f;

// `maxFragment` is the largest fragment (header included), i.e. ATT_MTU - 3.
std::vector<Bytes> fragment(const Bytes &msg, size_t maxFragment);

class Reassembler {
public:
  enum class Result { kIncomplete, kComplete, kError };

  explicit Reassembler(size_t maxMessage) : max_(maxMessage) {}

  // Feeds one fragment. On kComplete the message is moved into `out`.
  // On kError the partial message is discarded and `error` names the cause.
  Result feed(const uint8_t *data, size_t len, Bytes &out, const char *&error);
  void reset();

private:
  size_t max_;
  Bytes buf_;
  bool active_ = false;
  uint8_t next_ = 0;
};

} // namespace rl
