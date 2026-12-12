#pragma once

#include <cstddef>
#include <cstdint>

namespace rl {

// Non-owning views: callers retain ownership of the underlying storage.
struct ByteView {
  const uint8_t *data;
  size_t size;
};

struct ByteBuffer {
  uint8_t *data;
  size_t size;
  size_t capacity;
};

} // namespace rl