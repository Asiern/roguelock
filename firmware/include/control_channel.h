#pragma once

#include "config.h"

namespace rl {

class Device;

class ControlChannel {
public:
  explicit ControlChannel(Device &device) : device_(device) {}
  int init();
  void poll();

private:
  void handleLine();
  Device &device_;
  char line_[kMaxControlLine + 1]{};
  size_t size_ = 0;
  bool overflow_ = false;
};

} // namespace rl
