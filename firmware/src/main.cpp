#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "control_channel.h"
#include "device.h"

int main(void) {

  rl::Device device;
  rl::ControlChannel control(device);

  int error = device.init();
  if (error != 0) {
    printk("RogueLock: device initialization failed (%d)\n", error);
    return error;
  }
  error = control.init();
  if (error != 0) {
    printk("RogueLock: control channel initialization failed (%d)\n", error);
    return error;
  }

  while (1) {
    control.poll();
    device.poll();
    k_sleep(K_MSEC(10));
  }

  return 0;
}