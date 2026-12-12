// RogueLock: emulated BLE lock for hardware-in-the-loop security tests.
// See PROTOCOL.md for the BLE protocol and the serial control channel.

#include <Arduino.h>

#include "config.h"
#include "control/control_channel.h"
#include "device.h"
#include "security/crypto.h"

static rl::Device device;
static rl::ControlChannel control(device);

void setup() {
  Serial.begin(rl::kSerialBaud);
  Serial.println("RogueLock starting...");

  if (!rl::crypto::init()) {
    Serial.println("FATAL: psa_crypto_init failed");
    for (;;) delay(1000);
  }

  device.begin();
  control.begin();
}

void loop() {
  control.poll();
  device.loop();
  delay(1);
}
