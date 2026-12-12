#pragma once

#include <string>

#include <ArduinoJson.h>

#include "config.h"

// Serial control channel used by the HIL orchestrator (PROTOCOL.md §6).
// Newline-delimited JSON: lines starting with '{' are frames, anything else
// is free-form debug log.

namespace rl {

class Device;

class ControlChannel {
public:
  explicit ControlChannel(Device &device) : device_(device) {}

  void begin();
  void poll();

private:
  void handleLine(const std::string &line);
  void dispatch(const char *cmd, JsonObjectConst req, JsonObject resp);
  bool parseFlaws(JsonVariantConst v, Flaws &out, JsonObject resp);

  Device &device_;
  std::string line_;
  bool overflow_ = false;
  bool restartPending_ = false;
};

} // namespace rl
