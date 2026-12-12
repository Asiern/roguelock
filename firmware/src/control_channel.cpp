#include "control_channel.h"

#include "control_json.h"
#include "control_uart.h"
#include "device.h"

#include <cerrno>
#include <cstring>
#include <string>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/reboot.h>

namespace rl {
namespace {

const char *modeName(SecurityMode mode) {
  switch (mode) {
  case SecurityMode::kPlaintext: return "plaintext";
  case SecurityMode::kAead: return "aead";
  case SecurityMode::kDtls: return "dtls";
  }
  return "unknown";
}

bool parseMode(const char *text, SecurityMode &mode) {
  if (!text) return false;
  if (!std::strcmp(text, "plaintext")) mode = SecurityMode::kPlaintext;
  else if (!std::strcmp(text, "aead")) mode = SecurityMode::kAead;
  else if (!std::strcmp(text, "dtls")) mode = SecurityMode::kDtls;
  else return false;
  return true;
}

int nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool parseKey(const char *text, uint8_t key[64], size_t &size) {
  if (!text) return false;
  size_t chars = std::strlen(text);
  if (chars < 32 || chars > 128 || (chars & 1)) return false;
  size = chars / 2;
  for (size_t i = 0; i < size; ++i) {
    int high = nibble(text[i * 2]);
    int low = nibble(text[i * 2 + 1]);
    if (high < 0 || low < 0) return false;
    key[i] = static_cast<uint8_t>((high << 4) | low);
  }
  return true;
}

std::string flawsJson(const Flaws &flaws) {
  std::string result = "[";
  if (flaws.reuseChallenge) result += "\"reuse_challenge\",";
  if (flaws.skipAuth) result += "\"skip_auth\",";
  if (flaws.noCounterCheck) result += "\"no_counter_check\",";
  if (result.back() == ',') result.pop_back();
  result += "]";
  return result;
}

void responsePrefix(int64_t fields, const control_request &request, bool ok) {
  if (fields & CONTROL_FIELD_ID)
    printk("{\"id\":%d,\"ok\":%s", request.id, ok ? "true" : "false");
  else
    printk("{\"ok\":%s", ok ? "true" : "false");
}

void fail(int64_t fields, const control_request &request, const char *error) {
  responsePrefix(fields, request, false);
  printk(",\"error\":\"%s\"}\n", error);
}
} // namespace

int ControlChannel::init() {
  const int error = control_uart_init();
  if (error) return error;
  printk("{\"evt\":\"boot\",\"t\":%u,\"fw\":\"%u.%u.%u\","
         "\"proto\":%u,\"security\":\"%s\"}\n", k_uptime_get_32(),
         kFwVersion[0], kFwVersion[1], kFwVersion[2], kProtocolVersion,
         modeName(device_.mode()));
  return 0;
}

void ControlChannel::poll() {
  unsigned char ch;
  for (;;) {
    const int result = control_uart_read(&ch);
    if (result == -EAGAIN) break;
    if (result == -EOVERFLOW) {
      printk("RogueLock: UART receive overflow; discarding current line\n");
      size_ = 0;
      overflow_ = true;
      continue;
    }
    if (result) {
      printk("RogueLock: UART receive error (%d)\n", result);
      break;
    }
    if (ch == '\r') continue;
    if (ch != '\n') {
      if (size_ < kMaxControlLine) line_[size_++] = static_cast<char>(ch);
      else overflow_ = true;
      continue;
    }
    if (overflow_) {
      printk("{\"ok\":false,\"error\":\"line too long\"}\n");
    } else if (size_ && line_[0] == '{') {
      line_[size_] = '\0';
      handleLine();
    }
    size_ = 0;
    overflow_ = false;
  }
}

void ControlChannel::handleLine() {
  control_request request{};
  const int64_t fields = control_json_parse(line_, size_, &request);
  if (fields < 0) return fail(0, request, "invalid json");
  if (!(fields & CONTROL_FIELD_CMD) || !request.cmd) return fail(fields, request, "missing cmd");

  bool restart = false;
  const char *error = nullptr;
  std::string extra;
  if (!std::strcmp(request.cmd, "ping")) {
    extra = ",\"proto\":1";
  } else if (!std::strcmp(request.cmd, "reset")) {
    restart = true;
  } else if (!std::strcmp(request.cmd, "get_state")) {
    const BlePipe &pipe = device_.pipe();
    const std::string flaws = flawsJson(device_.flaws());
    responsePrefix(fields, request, true);
    printk(",\"lock\":\"%s\",\"security\":\"%s\",\"flaws\":%s,"
           "\"connected\":%s,\"session\":\"%s\",\"advertising\":%s,"
           "\"stack_connections\":%d,\"users\":%u",
           device_.lock().state() == LockState::kLocked ? "locked" : "unlocked",
           modeName(device_.mode()), flaws.c_str(), pipe.connected() ? "true" : "false",
           device_.sessionState(), pipe.advertising() ? "true" : "false",
           pipe.connected() ? 1 : 0, static_cast<unsigned>(device_.lock().userCount()));
    if (pipe.connected()) printk(",\"peer\":\"%s\"", pipe.peer());
    printk("}\n");
    return;
  } else if (!std::strcmp(request.cmd, "configure")) {
    SecurityMode mode = device_.mode();
    Flaws flaws = device_.flaws();
    if ((fields & CONTROL_FIELD_SECURITY) && !parseMode(request.security, mode))
      error = "unknown security mode";
    if (!error && (fields & CONTROL_FIELD_FLAWS)) {
      flaws = {};
      for (size_t i = 0; i < request.flaws_count; ++i) {
        const char *name = request.flaws[i];
        if (!std::strcmp(name, "reuse_challenge")) flaws.reuseChallenge = true;
        else if (!std::strcmp(name, "skip_auth")) flaws.skipAuth = true;
        else if (!std::strcmp(name, "no_counter_check")) flaws.noCounterCheck = true;
        else { error = "unknown flaw"; break; }
      }
    }
    if (!error && device_.configure(mode, flaws)) error = "configuration failed";
  } else if (!std::strcmp(request.cmd, "set_psk") ||
             !std::strcmp(request.cmd, "set_user")) {
    uint8_t key[64]{};
    size_t keySize = 0;
    const bool isPsk = !std::strcmp(request.cmd, "set_psk");
    if (!parseKey(isPsk ? request.psk : request.key, key, keySize))
      error = isPsk ? "psk must be 16..64 bytes of hex" : "key must be 16..64 bytes of hex";
    else if (!isPsk && (!(fields & CONTROL_FIELD_USER_ID) ||
                        request.user_id < 0 || request.user_id > UINT16_MAX))
      error = "user_id must be 0..65535";
    else if (isPsk ? !device_.setPsk({key, keySize})
                   : !device_.lock().setUser(static_cast<uint16_t>(request.user_id),
                                             {key, keySize}))
      error = "key provisioning failed";
    volatile uint8_t *wipe = key;
    for (size_t i = 0; i < sizeof(key); ++i) wipe[i] = 0;
  } else if (!std::strcmp(request.cmd, "clear_users")) {
    device_.lock().clearUsers();
  } else if (!std::strcmp(request.cmd, "set_lock")) {
    if (!request.state ||
        (std::strcmp(request.state, "locked") && std::strcmp(request.state, "unlocked")))
      error = "state must be locked|unlocked";
    else {
      const bool locked = !std::strcmp(request.state, "locked");
      device_.lock().setState(locked ? LockState::kLocked : LockState::kUnlocked,
                              LockReason::kControl);
      extra = locked ? ",\"lock\":\"locked\"" : ",\"lock\":\"unlocked\"";
    }
  } else if (!std::strcmp(request.cmd, "disconnect")) {
    if (device_.disconnect()) error = "disconnect failed";
  } else {
    error = "unknown cmd";
  }
  if (error) return fail(fields, request, error);
  responsePrefix(fields, request, true);
  printk("%s}\n", extra.c_str());
  if (restart) {
    k_sleep(K_MSEC(50));
    sys_reboot(SYS_REBOOT_COLD);
  }
}

} // namespace rl
