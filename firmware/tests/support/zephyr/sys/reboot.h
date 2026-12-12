#pragma once

#define SYS_REBOOT_COLD 0
#ifdef __cplusplus
extern "C" {
#endif
void sys_reboot(int type);
#ifdef __cplusplus
}
#endif
