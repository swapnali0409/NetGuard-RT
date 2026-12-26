#include "serial.h"
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <termios.h>
#include <errno.h>
#include <arpa/inet.h>
int serial_open(const char *device)
{
    int fd = open(device, O_RDWR | O_NOCTTY);

    if (fd < 0)
    {
        perror("Serial open failed");
        return -1;
    }

    struct termios tty;

    if (tcgetattr(fd, &tty) != 0)
    {
        perror("tcgetattr failed");
        close(fd);
        return -1;
    }

    cfmakeraw(&tty);

    cfsetispeed(&tty, B115200);
    cfsetospeed(&tty, B115200);

    tty.c_cflag &= ~(PARENB | CSTOPB | CSIZE);
    tty.c_cflag &= ~CRTSCTS;
    tty.c_cflag |= CS8 | CREAD | CLOCAL;

    if (tcsetattr(fd, TCSANOW, &tty) != 0)
    {
        perror("Serial configuration failed");
        close(fd);
        return -1;
    }

    return fd;
}

int serial_send_event(int fd, char event)
{
    if (event < '1' || event > '5')
    {
        fprintf(stderr, "Invalid event code\n");
        return -1;
    }

    ssize_t result;

    do
    {
        result = write(fd, &event, 1);
    }
    while (result < 0 && errno == EINTR);

    if (result != 1)
    {
        fprintf(stderr, "Serial transmission failed\n");
        return -1;
    }

    if (tcdrain(fd) != 0)
    {
        perror("tcdrain failed");
        return -1;
    }

    return 0;
}

void serial_close(int fd)
{
    if (fd >= 0)
    {
        close(fd);
    }
}
static int serial_send_frame(int fd, const char *message, size_t length)
{
    size_t sent = 0;

    while (sent < (size_t)length)
    {
        ssize_t result = write(fd,
                               message + sent,
                               length - sent);

        if (result < 0 && errno == EINTR)
        {
            continue;
        }

        if (result <= 0)
        {
            fprintf(stderr, "UART transmission failed\n");
            return -1;
        }

        sent += result;
    }

    if (tcdrain(fd) != 0)
    {
        perror("tcdrain failed");
        return -1;
    }

    return 0;
}


int serial_send_heartbeat(int fd)
{
    return serial_send_frame(fd, "HB\n", 3);
}

int serial_send_security_event(int fd,
                               char event,
                               const char *src_ip)
{
    struct in_addr addr;

    if (event < '1' || event > '5')
    {
        fprintf(stderr, "Invalid event code\n");
        return -1;
    }

    if (src_ip == NULL ||
        inet_pton(AF_INET, src_ip, &addr) != 1)
    {
        fprintf(stderr, "Invalid source IP\n");
        return -1;
    }

    char message[32];

    int length = snprintf(message,
                          sizeof(message),
                          "%c,%s\n",
                          event, src_ip);

    if (length < 0 ||
        length >= (int)sizeof(message))
    {
        return -1;
    }

    return serial_send_frame(fd, message, (size_t)length);
}
