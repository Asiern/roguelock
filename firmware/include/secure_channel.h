#pragma once

#include "bytes.h"
#include "config.h"

#include <psa/crypto.h>

namespace rl {

enum class RecordType : uint8_t {
  kAlert = 0x15,
  kHandshake = 0x16,
  kData = 0x17,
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

struct RecordResult {
  enum class Kind { kNone, kApplication, kFatal };
  Kind kind;
  Alert alert;
};

class SecureChannel {
public:
  SecureChannel() = default;
  ~SecureChannel();
  SecureChannel(const SecureChannel &) = delete;
  SecureChannel &operator=(const SecureChannel &) = delete;

  bool configure(SecurityMode mode, ByteView psk, const Flaws &flaws);
  SecurityMode mode() const { return mode_; }
  void reset();
  bool established() const;
  RecordResult onRecord(ByteView record, ByteBuffer &reply, ByteBuffer &application);
  bool seal(ByteView application, ByteBuffer &record);

private:
  enum class State { kAwaitHello, kAwaitFinished, kEstablished, kFailed };
  RecordResult fail(Alert alert, ByteBuffer &reply);
  RecordResult clientHello(ByteView record, ByteBuffer &reply);
  RecordResult clientFinished(ByteView record, ByteBuffer &reply);
  RecordResult open(ByteView record, ByteBuffer &application, ByteBuffer &reply);

  SecurityMode mode_ = SecurityMode::kAead;
  Flaws flaws_{};
  uint8_t psk_[64]{};
  size_t pskSize_ = 0;
  State state_ = State::kAwaitHello;
  uint8_t transcriptHash_[32]{};
  uint8_t finishedKey_[32]{};
  psa_key_id_t receiveKey_ = PSA_KEY_ID_NULL;
  psa_key_id_t sendKey_ = PSA_KEY_ID_NULL;
  uint32_t sendCounter_ = 0;
  uint32_t lastCounter_ = 0;
  bool received_ = false;
};

} // namespace rl
