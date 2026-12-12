#pragma once

#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

namespace rl {

using Bytes = std::vector<uint8_t>;

inline void putU16(Bytes &b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v >> 8));
  b.push_back(static_cast<uint8_t>(v));
}

inline void putU32(Bytes &b, uint32_t v) {
  for (int s = 24; s >= 0; s -= 8) b.push_back(static_cast<uint8_t>(v >> s));
}

inline uint16_t getU16(const uint8_t *p) {
  return static_cast<uint16_t>(p[0] << 8 | p[1]);
}

inline uint32_t getU32(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) << 24 | static_cast<uint32_t>(p[1]) << 16 |
         static_cast<uint32_t>(p[2]) << 8 | p[3];
}

inline void append(Bytes &dst, const uint8_t *src, size_t n) {
  dst.insert(dst.end(), src, src + n);
}

std::string toHex(const uint8_t *data, size_t n);
inline std::string toHex(const Bytes &b) { return toHex(b.data(), b.size()); }

// Returns false on odd length or non-hex characters.
bool fromHex(const char *hex, Bytes &out);

} // namespace rl
