#pragma once

#include <stdarg.h>
#include <stdio.h>

static inline int printk(const char *format, ...)
{
  va_list args;
  va_start(args, format);
#ifdef ROGUELOCK_TEST_PRINTK_STDOUT
  int result = vfprintf(stdout, format, args);
#else
  int result = vfprintf(stderr, format, args);
#endif
  va_end(args);
  return result;
}
