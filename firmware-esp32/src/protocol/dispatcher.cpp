#include "protocol/dispatcher.h"

#include <Arduino.h>
#include <string.h>

#include "security/crypto.h"

namespace rl {

namespace {
constexpr size_t kProofLen = 32;
constexpr size_t kActuatePayloadLen = 2 + kProofLen; // user_id | proof
} // namespace

void Dispatcher::reset() {
  memset(challenge_, 0, sizeof(challenge_));
  challengeValid_ = false;
}

bool Dispatcher::handle(const Message &req, Message &resp) {
  resp.version = kProtocolVersion;
  resp.type = req.type | kResponseBit;
  resp.seq = req.seq;
  resp.payload.clear();

  Bytes body;
  Status st;
  if (req.version != kProtocolVersion) {
    st = Status::kUnsupported;
  } else {
    switch (req.type) {
    case kGetInfo: st = getInfo(body); break;
    case kGetChallenge: st = getChallenge(body); break;
    case kUnlock: st = actuate(req, LockState::kUnlocked, body); break;
    case kLock: st = actuate(req, LockState::kLocked, body); break;
    case kGetStatus:
      st = Status::kOk;
      body.push_back(static_cast<uint8_t>(lock_.state()));
      break;
    default: st = Status::kUnsupported; break;
    }
  }
  resp.payload.push_back(static_cast<uint8_t>(st));
  append(resp.payload, body.data(), body.size());
  return true;
}

// status | proto | fw[3] | modes | active_mode | lock_state | model_len | model
Status Dispatcher::getInfo(Bytes &out) {
  out.push_back(kProtocolVersion);
  append(out, kFwVersion, sizeof(kFwVersion));
  out.push_back(kImplementedModes);
  out.push_back(static_cast<uint8_t>(mode_));
  out.push_back(static_cast<uint8_t>(lock_.state()));
  const size_t n = strlen(kModel);
  out.push_back(static_cast<uint8_t>(n));
  append(out, reinterpret_cast<const uint8_t *>(kModel), n);
  return Status::kOk;
}

Status Dispatcher::getChallenge(Bytes &out) {
  if (!crypto::random(challenge_, sizeof(challenge_))) return Status::kInternalError;
  challengeValid_ = true;
  challengeAt_ = millis();
  append(out, challenge_, sizeof(challenge_));
  return Status::kOk;
}

// Request payload: user_id u16 | proof[32]
// proof = HMAC-SHA256(k_user, challenge || type || seq || user_id)
Status Dispatcher::actuate(const Message &req, LockState target, Bytes &out) {
  auto done = [&](Status s) {
    out.push_back(static_cast<uint8_t>(lock_.state()));
    return s;
  };

  if (req.payload.size() != kActuatePayloadLen) return done(Status::kBadRequest);
  const uint16_t userId = getU16(req.payload.data());
  const uint8_t *proof = req.payload.data() + 2;

  if (!flaws_.skipAuth) {
    const bool fresh = challengeValid_ && (flaws_.reuseChallenge ||
                                           millis() - challengeAt_ <= kChallengeTtlMs);
    if (!fresh) return done(Status::kBadChallenge);

    Bytes signedData(challenge_, challenge_ + sizeof(challenge_));
    signedData.push_back(req.type);
    putU16(signedData, req.seq);
    putU16(signedData, userId);
    // A challenge is single-use whether or not the proof verifies.
    if (!flaws_.reuseChallenge) reset();

    const Bytes *key = lock_.userKey(userId);
    if (!key || !crypto::hmacSha256Verify(key->data(), key->size(), signedData.data(),
                                          signedData.size(), proof, kProofLen))
      return done(Status::kDenied);
  }

  lock_.set(target, LockReason::kApp);
  return done(Status::kOk);
}

// EVENT payload: lock_state | reason
Message Dispatcher::event(LockState s, LockReason why) {
  Message m;
  m.version = kProtocolVersion;
  m.type = kEvent;
  m.seq = eventSeq_++;
  m.payload = {static_cast<uint8_t>(s), static_cast<uint8_t>(why)};
  return m;
}

} // namespace rl
