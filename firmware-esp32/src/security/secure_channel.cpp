#include "security/secure_channel.h"

#include "security/aead_channel.h"
#include "security/dtls_channel.h"
#include "security/plaintext_channel.h"

namespace rl {

const char *alertName(Alert a) {
  switch (a) {
  case Alert::kNone: return "none";
  case Alert::kHandshakeFailure: return "handshake_failure";
  case Alert::kDecryptError: return "decrypt_error";
  case Alert::kReplay: return "replay";
  case Alert::kUnexpectedMessage: return "unexpected_message";
  case Alert::kUnsupportedMode: return "unsupported_mode";
  case Alert::kInternalError: return "internal_error";
  }
  return "unknown";
}

Bytes alertRecord(Alert a) { return Bytes{kRecordAlert, static_cast<uint8_t>(a)}; }

RecvResult DtlsChannel::onRecord(const Bytes &) {
  RecvResult r;
  r.kind = RecvResult::Kind::kFatal;
  r.alert = Alert::kUnsupportedMode;
  r.reply.push_back(alertRecord(r.alert));
  return r;
}

std::unique_ptr<SecureChannel> makeChannel(SecurityMode mode, const Bytes &psk,
                                           const Flaws &flaws) {
  switch (mode) {
  case SecurityMode::kPlaintext: return std::make_unique<PlaintextChannel>();
  case SecurityMode::kAead: return std::make_unique<AeadChannel>(psk, flaws);
  case SecurityMode::kDtls: return std::make_unique<DtlsChannel>(psk);
  }
  return nullptr;
}

} // namespace rl
