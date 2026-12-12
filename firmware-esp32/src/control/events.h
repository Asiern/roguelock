#pragma once

#include <ArduinoJson.h>

// Asynchronous events written to the serial control channel as JSON lines
// (PROTOCOL.md §6.3). Every event carries "evt" and a millisecond timestamp
// "t". Only call from the Arduino loop task: Serial writes are not locked.

namespace rl::events {

// Creates a document pre-filled with "evt" and "t".
JsonDocument make(const char *evt);

// Serialises the document as one line on the control channel.
void emit(const JsonDocument &doc);

} // namespace rl::events
