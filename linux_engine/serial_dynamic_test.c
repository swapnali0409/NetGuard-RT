#include "serial.h"
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    int fd = serial_open("/dev/ttyACM0");

    if (fd < 0)
    {
        return 1;
    }

    printf("STM32 connected successfully\n");

    if (serial_send_security_event(
            fd, '2', "192.168.1.25") != 0)
        goto fail;

    sleep(3);

    if (serial_send_security_event(
            fd, '3', "10.20.30.40") != 0)
        goto fail;

    sleep(3);

    if (serial_send_security_event(
            fd, '4', "192.168.1.95") != 0)
        goto fail;

    serial_close(fd);

    printf("Dynamic UART transmission completed\n");

    return 0;

fail:
    serial_close(fd);
    return 1;
}
