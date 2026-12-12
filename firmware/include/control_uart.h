#pragma once

#ifdef __cplusplus
extern "C" {
#endif

int control_uart_init(void);
/* Returns 0 for a byte, -EAGAIN if empty, or -EOVERFLOW after data loss. */
int control_uart_read(unsigned char *ch);

#ifdef __cplusplus
}
#endif
