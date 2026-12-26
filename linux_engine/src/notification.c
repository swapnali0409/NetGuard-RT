#include "config.h"

#include <stdio.h>
#include <string.h>
#include "serial.h"
#include "notification.h"

void notify_stm32(const char *alert_type, const char *src_ip)
{
    char event;

    if (strcmp(alert_type, "Possible ICMP Flood") == 0)
    {
        event = '3';
    }
    else if (strcmp(alert_type, "Possible Port Scan") == 0)
    {
        event = '4';
    }
else if (strcmp(alert_type, "Modbus Policy Violation") == 0 ||
          strcmp(alert_type, "Modbus Request Rate Exceeded" ) == 0) 
{
    event = '5';
}
    else if (
        strcmp(alert_type, "Suspicious SYN+FIN") == 0 ||
        strcmp(alert_type, "Suspicious SYN+RST") == 0 ||
        strcmp(alert_type, "NULL TCP Flags") == 0 ||
        strcmp(alert_type, "Possible Xmas Scan") == 0)
    {
        event = '2';
    }
    else
    {
        return;
    }

    int fd = serial_open(STM32_SERIAL_DEVICE);

    if (fd < 0)
    {
        printf("[UART] STM32 connection failed\n");
        return;
    }

    if (serial_send_security_event(fd, event, src_ip) == 0)
    {
        printf("[UART] Event %c sent to STM32\n", event);
    }
    else
    {
        printf("[UART] Event transmission failed\n");
    }

    serial_close(fd);
}
