#include "fragmenter.h"

#include <cstring>

namespace rl {

bool encodeFragment(ByteView record, size_t mtu, size_t offset, uint8_t index,
                    ByteBuffer &fragment, size_t &nextOffset) {
  if ((!record.data && record.size) || record.size > kMaxMessage ||
      offset > record.size || (offset == 0 && index != 0) ||
      (offset == record.size && offset != 0) || mtu < 5 ||
      !fragment.data || fragment.capacity == 0) return false;

  const size_t available = mtu - 4;
  const size_t remaining = record.size - offset;
  const size_t count = remaining < available ? remaining : available;
  if (count > fragment.capacity - 1) return false;
  if (count) std::memmove(fragment.data + 1, record.data + offset, count);
  uint8_t header = index & kFragIndexMask;
  if (offset == 0) header |= kFragStart;
  nextOffset = offset + count;
  if (nextOffset == record.size) header |= kFragEnd;
  fragment.data[0] = header;
  fragment.size = count + 1;
  return true;
}

void Fragmenter::reset() {
  size_ = 0;
  next_ = 0;
  active_ = false;
}

Fragmenter::Result Fragmenter::feed(ByteView fragment, ByteView &record,
                                    const char *&error) {
  record = {nullptr, 0};
  error = nullptr;
  if (!fragment.data || fragment.size == 0) {
    reset();
    error = "empty fragment";
    return Result::kError;
  }

  const uint8_t header = fragment.data[0];
  if (header & kFragStart) {
    reset();
    active_ = true;
  } else if (!active_) {
    error = "continuation without start";
    return Result::kError;
  }

  if ((header & kFragIndexMask) != next_) {
    reset();
    error = "fragment out of order";
    return Result::kError;
  }
  const size_t count = fragment.size - 1;
  if (count > kMaxMessage - size_) {
    reset();
    error = "message too large";
    return Result::kError;
  }
  if (count) {
    std::memcpy(data_ + size_, fragment.data + 1, count);
    size_ += count;
  }
  next_ = (next_ + 1) & kFragIndexMask;
  if (!(header & kFragEnd)) return Result::kIncomplete;

  record = {data_, size_};
  size_ = 0;
  next_ = 0;
  active_ = false;
  return Result::kComplete;
}

} // namespace rl
