
#include <stdio.h>
#include <time.h>
#include "config.h"
#include "logger.h"
#include "notification.h"
#include "kernel_event.h"
static void log_event(const char *path,
                      const char *category,
                      const char *message,
                      const char *field,
                      const char *ip)
{
    time_t now = time(NULL);
    struct tm time_info;
    char timestamp[30];

    if (now == (time_t)-1 ||
        localtime_r(&now, &time_info) == NULL)
    {
        fprintf(stderr, "Timestamp error\n");
        return;
    }

    if (strftime(timestamp, sizeof(timestamp),
                 "%Y-%m-%d %H:%M:%S",
                 &time_info) == 0)
    {
        fprintf(stderr, "Timestamp formatting error\n");
        return;
    }

    FILE *file = fopen(path, "a");

    if (file == NULL)
    {
        perror(path);
        return;
    }

    if (fprintf(file,
                "[%s] [%s] %s | %s: %s\n",
                timestamp, category,
                message, field, ip) < 0)
    {
        perror("Log write failed");
    }

    if (fclose(file) == EOF)
    {
        perror("Log close failed");
    }
}

void log_alert(const char *alert_type,
               const char *src_ip)
{
    notify_stm32(alert_type, src_ip);

    log_event(SECURITY_ALERT_LOG,
              "ALERT", alert_type,
              "Source", src_ip);

    kernel_event_publish(alert_type, src_ip);
}

void log_prevention(const char *action,
                    const char *ip)
{
    log_event(PREVENTION_EVENT_LOG,
              "IPS", action, "IP", ip);
}
