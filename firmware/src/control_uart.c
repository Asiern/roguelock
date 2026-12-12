#include "control_uart.h"

#include <errno.h>
#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/irq.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/ring_buffer.h>

static const struct device *uart = DEVICE_DT_GET(DT_CHOSEN(zephyr_console));
RING_BUF_DECLARE(rx_buffer, 2048);
static atomic_t overflow;

static void receive_interrupt(const struct device *device, void *user_data)
{
    ARG_UNUSED(user_data);
    if (!uart_irq_update(device)) return;
    while (uart_irq_rx_ready(device)) {
        uint8_t bytes[32];
        int count = uart_fifo_read(device, bytes, sizeof(bytes));
        if (count <= 0) break;
        if (!atomic_get(&overflow) &&
            ring_buf_put(&rx_buffer, bytes, count) != (uint32_t)count)
            atomic_set(&overflow, 1);
    }
}

int control_uart_init(void)
{
    if (!device_is_ready(uart)) return -ENODEV;
    int error = uart_irq_callback_user_data_set(uart, receive_interrupt, NULL);
    if (error) return error;
    uart_irq_rx_enable(uart);
    return 0;
}

int control_uart_read(unsigned char *ch)
{
    if (!ch) return -EINVAL;
    if (atomic_get(&overflow)) {
        unsigned int key = irq_lock();
        uart_irq_rx_disable(uart);
        ring_buf_reset(&rx_buffer);
        atomic_clear(&overflow);
        uart_irq_rx_enable(uart);
        irq_unlock(key);
        return -EOVERFLOW;
    }
    return ring_buf_get(&rx_buffer, ch, 1) == 1 ? 0 : -EAGAIN;
}
