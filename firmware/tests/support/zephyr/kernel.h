#pragma once

#include <stdint.h>

extern int64_t test_uptime_ms;
static inline int64_t k_uptime_get() { return test_uptime_ms; }
static inline uint32_t k_uptime_get_32() { return (uint32_t)test_uptime_ms; }
#define K_MSEC(ms) (ms)
static inline void k_sleep(int) {}
