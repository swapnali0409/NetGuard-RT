#include <stdio.h>
#include "ids.h"
#include "notification.h"

/* Mock STM32 notification for isolated testing */
void notify_stm32(const char *alert_type,
                  const char *src_ip)
{
    printf("[MOCK UART] %s | %s\n",
           alert_type, src_ip);
}

int main(void)
{
    printf("===== KERNEL INTEGRATION TEST =====\n");

    detect_tcp_attack(0x03, "198.51.100.10");

    printf("===== TEST COMPLETED =====\n");

    return 0;
}
