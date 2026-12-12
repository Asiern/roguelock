#pragma once

#include "bytes.h"
#include "config.h"

namespace rl {

constexpr uint8_t kFragStart = 0x80;
constexpr uint8_t kFragEnd = 0x40;
constexpr uint8_t kFragIndexMask = 0x3f;

// mtu is the ATT MTU. Pass offset and index as zero for the first fragment.
bool encodeFragment(ByteView record, size_t mtu, size_t offset, uint8_t index,
                    ByteBuffer &fragment, size_t &nextOffset);

class Fragmenter {
public:
  enum class Result { kIncomplete, kComplete, kError };

  // A completed record remains valid until the next feed or reset.
  Result feed(ByteView fragment, ByteView &record, const char *&error);
  void reset();

private:
  uint8_t data_[kMaxMessage]{};
  size_t size_ = 0;
  uint8_t next_ = 0;
  bool active_ = false;
};

} // namespace rl
