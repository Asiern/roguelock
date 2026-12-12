#include "config.h"

#include <string.h>

namespace rl {

const char *modeName(SecurityMode m) {
  switch (m) {
  case SecurityMode::kPlaintext: return "plaintext";
  case SecurityMode::kAead: return "aead";
  case SecurityMode::kDtls: return "dtls";
  }
  return "unknown";
}

bool modeFromName(const char *name, SecurityMode &out) {
  if (!name) return false;
  if (strcmp(name, "plaintext") == 0) out = SecurityMode::kPlaintext;
  else if (strcmp(name, "aead") == 0) out = SecurityMode::kAead;
  else if (strcmp(name, "dtls") == 0) out = SecurityMode::kDtls;
  else return false;
  return true;
}

} // namespace rl
