#pragma once

#include "security/secure_channel.h"

// DTLS 1.2 over the byte pipe (PROTOCOL.md §4.4). Each transport message
// carries one DTLS datagram; mbedTLS is driven through mbedtls_ssl_set_bio()
// with in-memory send/recv callbacks.
//
// TODO(dtls): not implemented yet. Selecting this mode makes the lock answer
// every record with an `unsupported_mode` alert, and GET_INFO does not list
// it in the supported-modes bitmask (config.h kImplementedModes).

namespace rl {

class DtlsChannel : public SecureChannel {
public:
  explicit DtlsChannel(const Bytes &psk) : psk_(psk) {}

  SecurityMode mode() const override { return SecurityMode::kDtls; }
  void reset() override {}
  bool established() const override { return false; }
  RecvResult onRecord(const Bytes &record) override;
  bool seal(const Bytes &, Bytes &) override { return false; }

private:
  Bytes psk_;
};

} // namespace rl
