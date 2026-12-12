#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct control_request {
  int32_t id;
  const char *cmd;
  const char *security;
  const char *flaws[8];
  size_t flaws_count;
  const char *psk;
  int32_t user_id;
  const char *key;
  const char *state;
};

enum {
  CONTROL_FIELD_ID = 1 << 0,
  CONTROL_FIELD_CMD = 1 << 1,
  CONTROL_FIELD_SECURITY = 1 << 2,
  CONTROL_FIELD_FLAWS = 1 << 3,
  CONTROL_FIELD_PSK = 1 << 4,
  CONTROL_FIELD_USER_ID = 1 << 5,
  CONTROL_FIELD_KEY = 1 << 6,
  CONTROL_FIELD_STATE = 1 << 7,
};

int64_t control_json_parse(char *line, size_t length, struct control_request *request);

#ifdef __cplusplus
}
#endif
