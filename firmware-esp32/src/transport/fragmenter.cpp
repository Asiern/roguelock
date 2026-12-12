#include "transport/fragmenter.h"

namespace rl {

std::vector<Bytes> fragment(const Bytes &msg, size_t maxFragment) {
  std::vector<Bytes> out;
  const size_t chunk = maxFragment > 1 ? maxFragment - 1 : 1;
  size_t off = 0;
  uint8_t index = 0;
  do {
    size_t n = msg.size() - off < chunk ? msg.size() - off : chunk;
    uint8_t hdr = index & kFragIndexMask;
    if (off == 0) hdr |= kFragStart;
    if (off + n == msg.size()) hdr |= kFragEnd;
    Bytes f;
    f.reserve(n + 1);
    f.push_back(hdr);
    append(f, msg.data() + off, n);
    out.push_back(std::move(f));
    off += n;
    ++index;
  } while (off < msg.size());
  return out;
}

void Reassembler::reset() {
  buf_.clear();
  active_ = false;
  next_ = 0;
}

Reassembler::Result Reassembler::feed(const uint8_t *data, size_t len, Bytes &out,
                                      const char *&error) {
  if (len == 0) {
    error = "empty fragment";
    reset();
    return Result::kError;
  }
  const uint8_t hdr = data[0];
  const uint8_t index = hdr & kFragIndexMask;

  if (hdr & kFragStart) {
    reset();
    active_ = true;
  } else if (!active_) {
    error = "continuation without start";
    return Result::kError;
  }
  if (index != next_) {
    error = "fragment out of order";
    reset();
    return Result::kError;
  }
  if (buf_.size() + len - 1 > max_) {
    error = "message too large";
    reset();
    return Result::kError;
  }
  append(buf_, data + 1, len - 1);
  next_ = (next_ + 1) & kFragIndexMask;

  if (hdr & kFragEnd) {
    out = std::move(buf_);
    reset();
    return Result::kComplete;
  }
  return Result::kIncomplete;
}

} // namespace rl
