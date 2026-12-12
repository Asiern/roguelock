#include "device.h"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

int64_t test_uptime_ms = 0;
static std::vector<std::vector<uint8_t>> sent;

namespace rl {
int BlePipe::init(Listener &listener) {
  listener_ = &listener;
  return 0;
}
int BlePipe::startAdvertising(SecurityMode mode) {
  mode_ = mode;
  connection_ = reinterpret_cast<bt_conn *>(1);
  std::strcpy(peer_, "test-peer");
  return 0;
}
int BlePipe::send(ByteView record) {
  sent.emplace_back(record.data, record.data + record.size);
  return 0;
}
int BlePipe::disconnect() { connection_ = nullptr; return 0; }
void BlePipe::poll() {}
} // namespace rl

static std::string toHex(const std::vector<uint8_t> &data) {
  static const char digits[] = "0123456789abcdef";
  std::string result;
  for (uint8_t value : data) {
    result.push_back(digits[value >> 4]);
    result.push_back(digits[value & 15]);
  }
  return result;
}

int main(int argc, char **argv) {
  rl::Device device;
  if (device.init()) return 1;
  if (argc > 1 && std::string(argv[1]) == "plaintext" &&
      device.configure(rl::SecurityMode::kPlaintext, {})) return 1;
  device.onConnect("test-peer");
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.size() % 2) return 1;
    std::vector<uint8_t> input;
    for (size_t i = 0; i < line.size(); i += 2) {
      unsigned value;
      if (std::sscanf(line.substr(i, 2).c_str(), "%2x", &value) != 1) return 1;
      input.push_back(value);
    }
    sent.clear();
    device.onRecord({input.data(), input.size()});
    device.poll();
    if (sent.empty()) std::cout << "-";
    for (size_t i = 0; i < sent.size(); ++i) {
      if (i) std::cout << " ";
      std::cout << toHex(sent[i]);
    }
    std::cout << std::endl;
  }
}
