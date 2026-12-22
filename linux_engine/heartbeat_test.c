#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <termios.h>
#include "serial.h"

int main(void)
{
    int fd = serial_open("/dev/ttyACM0");

    if (fd < 0)
    {
        printf("Failed to connect to STM32\n");
        return 1;
    }

    printf("Connected to STM32\n");
    printf("Linux heartbeat started\n\n");

    const char heartbeat[] = "HB\n";
    unsigned int count = 0;

    while (1)
    {
        size_t sent = 0;

        while (sent < sizeof(heartbeat) - 1)
        {
            ssize_t result = write(
                fd,
                heartbeat + sent,
                sizeof(heartbeat) - 1 - sent
            );

            if (result < 0 && errno == EINTR)
                continue;

            if (result <= 0)
            {
                perror("Heartbeat transmission failed");
                serial_close(fd);
                return 1;
            }

            sent += result;
        }

        if (tcdrain(fd) < 0)
        {
            perror("UART drain failed");
            serial_close(fd);
            return 1;
        }

        count++;

        printf("[HEARTBEAT] Message %u sent\n", count);

        sleep(1);
    }

    serial_close(fd);

    return 0;
}
