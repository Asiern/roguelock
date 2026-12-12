#include <errno.h>
#include <stdint.h>
#include <stdlib.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

static const struct gpio_dt_spec led = GPIO_DT_SPEC_GET(DT_ALIAS(led0), gpios);
static const struct bt_data ad[] = {
    BT_DATA_BYTES(BT_DATA_FLAGS, BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR),
};
static const struct bt_data sd[] = {
    BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME,
            sizeof(CONFIG_BT_DEVICE_NAME) - 1),
};

int posix_memalign(void **ptr, size_t alignment, size_t size) {
  if (alignment < sizeof(void *) || (alignment & (alignment - 1)) != 0) {
    return EINVAL;
  }
  if (size > SIZE_MAX - (alignment - 1)) {
    return ENOMEM;
  }
  void *memory =
      aligned_alloc(alignment, (size + alignment - 1) & ~(alignment - 1));
  if (memory == NULL) {
    return ENOMEM;
  }
  *ptr = memory;
  return 0;
}

int rl_initialize(void) {
  int err;
  if (!gpio_is_ready_dt(&led)) {
    return -ENODEV;
  }
  err = gpio_pin_configure_dt(&led, GPIO_OUTPUT_INACTIVE);
  if (err) {
    return err;
  }
  err = bt_enable(NULL);
  if (err) {
    return err;
  }
  return bt_le_adv_start(BT_LE_ADV_CONN_FAST_1, ad, ARRAY_SIZE(ad), sd,
                         ARRAY_SIZE(sd));
}

int rl_toggle_led(void) { return gpio_pin_toggle_dt(&led); }

void rl_sleep_ms(int32_t duration) { k_msleep(duration); }

void rl_report_error(int32_t error) {
  printk("RogueLock Swift prototype error: %d\n", error);
}

extern void rl_swift_main(void);

int main(void) {
  printk("Starting RogueLock Swift prototype\n");
  rl_swift_main();
  return 0;
}
