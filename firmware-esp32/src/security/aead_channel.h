#pragma once

#include <psa/crypto.h>

#include "security/secure_channel.h"

// PSK-authenticated ECDHE handshake + AES-128-GCM records (PROTOCOL.md §4.3).
//
//   app  -> lock  HS ClientHello     suite | app_pub(65) | app_random(16)
//   lock -> app   HS ServerHello     lock_pub(65) | lock_random(16) | lock_mac(32)
//   app  -> lock  HS ClientFinished  app_mac(32)
//   both          DATA               ctr(4) | ciphertext | tag(16)

namespace rl {

class AeadChannel : public SecureChannel {
public:
  AeadChannel(const Bytes &psk, const Flaws &flaws) : psk_(psk), flaws_(flaws) {}
  ~AeadChannel() override { reset(); }

  SecurityMode mode() const override { return SecurityMode::kAead; }
  void reset() override;
  bool established() const override { return state_ == State::kEstablished; }
  RecvResult onRecord(const Bytes &record) override;
  bool seal(const Bytes &app, Bytes &record) override;

private:
  enum class State { kAwaitHello, kAwaitFinished, kEstablished, kFailed };

  RecvResult onClientHello(const Bytes &record);
  RecvResult onClientFinished(const Bytes &record);
  RecvResult onData(const Bytes &record);
  RecvResult fail(Alert a);

  Bytes psk_;
  const Flaws &flaws_;
  State state_ = State::kAwaitHello;
  uint8_t th_[32] = {};
  uint8_t finApp_[32] = {};
  psa_key_id_t rxKey_ = PSA_KEY_ID_NULL; // app -> lock
  psa_key_id_t txKey_ = PSA_KEY_ID_NULL; // lock -> app
  uint32_t txCtr_ = 0;
  uint32_t rxLast_ = 0;
  bool rxAny_ = false;
};

} // namespace rl
