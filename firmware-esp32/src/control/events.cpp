#include "control/events.h"

#include <Arduino.h>

namespace rl::events {

JsonDocument make(const char *evt) {
  JsonDocument doc;
  doc["evt"] = evt;
  doc["t"] = millis();
  return doc;
}

void emit(const JsonDocument &doc) {
  serializeJson(doc, Serial);
  Serial.print('\n');
}

} // namespace rl::events
