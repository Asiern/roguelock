#include "control_channel.h"
#include "control_uart.h"
#include "device.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <string>

int64_t test_uptime_ms = 0;
static std::string input;
static size_t inputOffset = 0;

extern "C" int control_uart_init() { return 0; }
extern "C" int control_uart_read(unsigned char *ch) {
  if (inputOffset == input.size()) return -EAGAIN;
  *ch = static_cast<unsigned char>(input[inputOffset++]);
  return 0;
}
extern "C" void sys_reboot(int) {}

namespace rl {
int BlePipe::init(Listener &listener) { listener_ = &listener; return 0; }
int BlePipe::startAdvertising(SecurityMode mode) { mode_ = mode; advertising_ = true; return 0; }
int BlePipe::send(ByteView) { return -1; }
int BlePipe::disconnect() { connection_ = nullptr; return 0; }
void BlePipe::poll() {}
} // namespace rl

int main() {
  rl::Device device;
  rl::ControlChannel control(device);
  if (device.init() || control.init()) return 1;
  std::cout.flush();
  std::string line;
  while (std::getline(std::cin, line)) {
    input = line + '\n';
    inputOffset = 0;
    control.poll();
    std::cout.flush();
  }
}
