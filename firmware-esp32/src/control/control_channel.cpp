#include "control/control_channel.h"

#include <Arduino.h>
#include <string.h>

#include "config.h"
#include "control/events.h"
#include "device.h"

namespace rl {

void ControlChannel::begin() {
  JsonDocument ev = events::make("boot");
  char fw[16];
  snprintf(fw, sizeof(fw), "%u.%u.%u", kFwVersion[0], kFwVersion[1], kFwVersion[2]);
  ev["fw"] = fw;
  ev["proto"] = kProtocolVersion;
  ev["security"] = modeName(device_.mode());
  events::emit(ev);
}

void ControlChannel::poll() {
  while (Serial.available() > 0) {
    const char c = static_cast<char>(Serial.read());
    if (c == '\r') continue;
    if (c != '\n') {
      if (line_.size() < kMaxControlLine) line_.push_back(c);
      else overflow_ = true;
      continue;
    }
    if (overflow_) {
      JsonDocument resp;
      resp["ok"] = false;
      resp["error"] = "line too long";
      events::emit(resp);
    } else if (!line_.empty() && line_[0] == '{') {
      handleLine(line_);
    }
    line_.clear();
    overflow_ = false;
  }

  if (restartPending_) {
    Serial.flush();
    delay(50);
    ESP.restart();
  }
}

static void fail(JsonObject resp, const char *error) {
  resp["ok"] = false;
  resp["error"] = error;
}

void ControlChannel::handleLine(const std::string &line) {
  JsonDocument req;
  JsonDocument doc;
  JsonObject resp = doc.to<JsonObject>();
  if (deserializeJson(req, line)) {
    fail(resp, "invalid json");
  } else {
    if (!req["id"].isNull()) resp["id"] = req["id"];
    const char *cmd = req["cmd"];
    if (!cmd) fail(resp, "missing cmd");
    else dispatch(cmd, req.as<JsonObjectConst>(), resp);
  }
  events::emit(doc);
}

bool ControlChannel::parseFlaws(JsonVariantConst v, Flaws &out, JsonObject resp) {
  out = Flaws{};
  if (v.isNull()) return true;
  if (!v.is<JsonArrayConst>()) {
    fail(resp, "flaws must be an array");
    return false;
  }
  for (JsonVariantConst f : v.as<JsonArrayConst>()) {
    const char *name = f.as<const char *>();
    if (!name) return fail(resp, "flaw must be a string"), false;
    if (strcmp(name, "reuse_challenge") == 0) out.reuseChallenge = true;
    else if (strcmp(name, "skip_auth") == 0) out.skipAuth = true;
    else if (strcmp(name, "no_counter_check") == 0) out.noCounterCheck = true;
    else return fail(resp, "unknown flaw"), false;
  }
  return true;
}

static void writeFlaws(const Flaws &f, JsonArray arr) {
  if (f.reuseChallenge) arr.add("reuse_challenge");
  if (f.skipAuth) arr.add("skip_auth");
  if (f.noCounterCheck) arr.add("no_counter_check");
}

void ControlChannel::dispatch(const char *cmd, JsonObjectConst req, JsonObject resp) {
  resp["ok"] = true;

  if (strcmp(cmd, "ping") == 0) {
    resp["proto"] = kProtocolVersion;

  } else if (strcmp(cmd, "reset") == 0) {
    restartPending_ = true; // after the response is written

  } else if (strcmp(cmd, "get_state") == 0) {
    resp["lock"] = lockStateName(device_.lock().state());
    resp["security"] = modeName(device_.mode());
    writeFlaws(device_.flaws(), resp["flaws"].to<JsonArray>());
    resp["connected"] = device_.connected();
    if (device_.connected()) resp["peer"] = device_.peer();
    resp["session"] = device_.sessionState();
    resp["advertising"] = device_.pipe().advertising();
    resp["stack_connections"] = device_.pipe().stackConnections();
    resp["users"] = device_.lock().userCount();

  } else if (strcmp(cmd, "configure") == 0) {
    SecurityMode mode = device_.mode();
    if (!req["security"].isNull() && !modeFromName(req["security"], mode))
      return fail(resp, "unknown security mode");
    Flaws flaws = device_.flaws();
    // "flaws" omitted: keep the current set; present: replace it.
    if (!req["flaws"].isNull() && !parseFlaws(req["flaws"], flaws, resp)) return;
    device_.configure(mode, flaws);

  } else if (strcmp(cmd, "set_psk") == 0) {
    Bytes psk;
    const char *hex = req["psk"];
    if (!hex || !fromHex(hex, psk) || psk.size() < 16 || psk.size() > 64)
      return fail(resp, "psk must be 16..64 bytes of hex");
    device_.setPsk(psk);

  } else if (strcmp(cmd, "set_user") == 0) {
    Bytes key;
    const char *hex = req["key"];
    if (!req["user_id"].is<uint16_t>()) return fail(resp, "user_id must be 0..65535");
    if (!hex || !fromHex(hex, key) || key.size() < 16 || key.size() > 64)
      return fail(resp, "key must be 16..64 bytes of hex");
    device_.lock().setUser(req["user_id"].as<uint16_t>(), key);

  } else if (strcmp(cmd, "clear_users") == 0) {
    device_.lock().clearUsers();

  } else if (strcmp(cmd, "set_lock") == 0) {
    LockState s;
    if (!lockStateFromName(req["state"], s)) return fail(resp, "state must be locked|unlocked");
    device_.lock().set(s, LockReason::kControl);
    resp["lock"] = lockStateName(device_.lock().state());

  } else if (strcmp(cmd, "disconnect") == 0) {
    device_.disconnect();

  } else {
    fail(resp, "unknown cmd");
  }
}

} // namespace rl
