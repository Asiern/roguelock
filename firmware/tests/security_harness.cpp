#include "secure_channel.h"

#include <cstdio>
#include <string>
#include <vector>
#include <iostream>

static bool fromHex(const std::string &text, std::vector<uint8_t> &out) {
  if (text.size() % 2) return false;
  for (size_t i = 0; i < text.size(); i += 2) {
    unsigned value;
    if (std::sscanf(text.substr(i, 2).c_str(), "%2x", &value) != 1) return false;
    out.push_back(static_cast<uint8_t>(value));
  }
  return true;
}

static std::string toHex(const uint8_t *data, size_t size) {
  static const char digits[] = "0123456789abcdef";
  std::string result;
  for (size_t i = 0; i < size; ++i) {
    result.push_back(digits[data[i] >> 4]);
    result.push_back(digits[data[i] & 15]);
  }
  return result;
}

int main(int argc, char **argv) {
  if (psa_crypto_init() != PSA_SUCCESS) return 1;
  uint8_t psk[32];
  for (size_t i = 0; i < sizeof(psk); ++i) psk[i] = i;
  rl::SecureChannel channel;
  rl::SecurityMode mode = rl::SecurityMode::kAead;
  rl::Flaws flaws{};
  if (argc > 1 && std::string(argv[1]) == "plaintext") mode = rl::SecurityMode::kPlaintext;
  if (argc > 1 && std::string(argv[1]) == "dtls") mode = rl::SecurityMode::kDtls;
  if (argc > 1 && std::string(argv[1]) == "replay") flaws.noCounterCheck = true;
  if (!channel.configure(mode, {psk, sizeof(psk)}, flaws)) return 1;
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.size() < 2) return 1;
    std::vector<uint8_t> input;
    if (!fromHex(line.substr(2), input)) return 1;
    uint8_t replyStorage[1024], appStorage[1024];
    rl::ByteBuffer reply{replyStorage, 0, sizeof(replyStorage)};
    rl::ByteBuffer app{appStorage, 0, sizeof(appStorage)};
    if (line[0] == 'r') {
      rl::RecordResult result = channel.onRecord({input.data(), input.size()}, reply, app);
      std::cout << static_cast<int>(result.kind) << " "
                << (reply.size ? toHex(reply.data, reply.size) : "-") << " "
                << (app.size ? toHex(app.data, app.size) : "-") << std::endl;
    } else if (line[0] == 's') {
      if (!channel.seal({input.data(), input.size()}, reply)) std::cout << "error" << std::endl;
      else std::cout << toHex(reply.data, reply.size) << std::endl;
    } else {
      return 1;
    }
  }
}
