#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <termios.h>

int main(void)
{
    int fd;
    struct termios tty;

    fd = open("/dev/ttyACM0", O_RDWR | O_NOCTTY);

    if (fd < 0)
    {
        perror("Serial port open failed");
        return 1;
    }

    if (tcgetattr(fd, &tty) != 0)
    {
        perror("tcgetattr failed");
        close(fd);
        return 1;
    }

    cfmakeraw(&tty);

    cfsetispeed(&tty, B115200);
    cfsetospeed(&tty, B115200);

    tty.c_cflag &= ~PARENB;
    tty.c_cflag &= ~CSTOPB;
    tty.c_cflag &= ~CSIZE;
    tty.c_cflag |= CS8;
    tty.c_cflag &= ~CRTSCTS;
    tty.c_cflag |= CREAD | CLOCAL;

    if (tcsetattr(fd, TCSANOW, &tty) != 0)
    {
        perror("Serial configuration failed");
        close(fd);
        return 1;
    }

    printf("Serial port connected successfully\n");

    char event = '3';

    if (write(fd, &event, 1) != 1)
    {
        perror("Transmission failed");
        close(fd);
        return 1;
    }

    tcdrain(fd);

    printf("Security event sent: %c\n", event);

    close(fd);

    return 0;
}
