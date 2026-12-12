#pragma once

#include <memory>

#include "common/bytes.h"
#include "config.h"

// Security layer between the byte pipe and the lock protocol (PROTOCOL.md §4).
// Every transport message is one *record*; its first byte is the content type.

namespace rl {

enum RecordType : uint8_t {
  kRecordAlert = 0x15,
  kRecordHandshake = 0x16,
  kRecordData = 0x17,
};

enum class Alert : uint8_t {
  kNone = 0x00,
  kHandshakeFailure = 0x01,
  kDecryptError = 0x02,
  kReplay = 0x03,
  kUnexpectedMessage = 0x04,
  kUnsupportedMode = 0x05,
  kInternalError = 0x06,
};

const char *alertName(Alert a);

// Outcome of feeding one incoming record to a channel.
struct RecvResult {
  enum class Kind { kNone, kAppData, kFatal } kind = Kind::kNone;
  Bytes app;                // kAppData: the decrypted lock-protocol message
  std::vector<Bytes> reply; // records to send back (handshake or alert)
  Alert alert = Alert::kNone;
};

// Lock-side (responder) channel. One instance lives for one BLE connection;
// reset() is called on every new connection.
class SecureChannel {
public:
  virtual ~SecureChannel() = default;
  virtual SecurityMode mode() const = 0;
  virtual void reset() = 0;
  virtual bool established() const = 0;
  virtual RecvResult onRecord(const Bytes &record) = 0;
  // Protects an outgoing lock-protocol message. False if not established.
  virtual bool seal(const Bytes &app, Bytes &record) = 0;
};

Bytes alertRecord(Alert a);

std::unique_ptr<SecureChannel> makeChannel(SecurityMode mode, const Bytes &psk,
                                           const Flaws &flaws);

} // namespace rl
