#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

#include "kernel_event.h"

#define KERNEL_DEVICE "/dev/netguard_events"
#define EVENT_SIZE 128

int kernel_event_publish(const char *alert_type,
                         const char *src_ip)
{
    const char *enabled = getenv("NETGUARD_KERNEL_EVENTS");

    if (enabled == NULL || strcmp(enabled, "1") != 0)
        return 0;

    char message[EVENT_SIZE];

    if (alert_type == NULL || src_ip == NULL)
        return -1;

    int length = snprintf(message, sizeof(message),
                          "[ALERT] %s | Source: %s\n",
                          alert_type, src_ip);

    if (length < 0 || length >= (int)sizeof(message))
    {
        fprintf(stderr, "[KERNEL] Event too large\n");
        return -1;
    }

    int fd = open(KERNEL_DEVICE, O_WRONLY | O_CLOEXEC);

    if (fd < 0)
    {
        perror("[KERNEL] Device open failed");
        return -1;
    }

    ssize_t written;

    do
    {
        written = write(fd, message, (size_t)length);
    }
    while (written < 0 && errno == EINTR);

    int result = 0;

    if (written < 0)
    {
        perror("[KERNEL] Event transmission failed");
        result = -1;
    }
    else if (written != length)
    {
        fprintf(stderr, "[KERNEL] Incomplete write\n");
        result = -1;
    }
    else
    {
        printf("[KERNEL] Security event queued\n");
    }

    close(fd);

    return result;
}
