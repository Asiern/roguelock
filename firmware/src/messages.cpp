#include "messages.h"

#include <cstring>

namespace rl {

bool decodeMessage(ByteView input, Message &message) {
  if (!input.data || input.size < kMessageHeaderSize) return false;
  const size_t payloadSize = (static_cast<size_t>(input.data[4]) << 8) | input.data[5];
  if (input.size - kMessageHeaderSize != payloadSize) return false;

  message.version = input.data[0];
  message.type = input.data[1];
  message.sequence = static_cast<uint16_t>((input.data[2] << 8) | input.data[3]);
  message.payload = {input.data + kMessageHeaderSize, payloadSize};
  return true;
}

bool encodeMessage(const Message &message, ByteBuffer &output) {
  if (!output.data || message.payload.size > UINT16_MAX ||
      (message.payload.size && !message.payload.data) ||
      output.capacity < kMessageHeaderSize ||
      message.payload.size > output.capacity - kMessageHeaderSize) return false;

  if (message.payload.size)
    std::memmove(output.data + kMessageHeaderSize, message.payload.data, message.payload.size);
  output.data[0] = message.version;
  output.data[1] = message.type;
  output.data[2] = static_cast<uint8_t>(message.sequence >> 8);
  output.data[3] = static_cast<uint8_t>(message.sequence);
  output.data[4] = static_cast<uint8_t>(message.payload.size >> 8);
  output.data[5] = static_cast<uint8_t>(message.payload.size);
  output.size = kMessageHeaderSize + message.payload.size;
  return true;
}

} // namespace rl
