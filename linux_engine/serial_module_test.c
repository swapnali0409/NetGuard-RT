#include <stdio.h>
#include <unistd.h>
#include "serial.h"

int main(void)
{
    int fd = serial_open("/dev/ttyACM0");

    if (fd < 0)
    {
        return 1;
    }

    printf("STM32 connected successfully\n");

    for (char event = '1'; event <= '4'; event++)
    {
        if (serial_send_event(fd, event) == 0)
        {
            printf("Event %c transmitted\n", event);
        }
        else
        {
            serial_close(fd);
            return 1;
        }

        sleep(3);
    }

    serial_close(fd);

    printf("Serial module test completed\n");

    return 0;
}
