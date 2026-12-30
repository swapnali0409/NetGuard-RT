#include "config.h"

#include <stdio.h>
#include <string.h>
#include "serial.h"
#include "notification.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <time.h>

static pthread_mutex_t tx_mutex = PTHREAD_MUTEX_INITIALIZER;
static int stm32_fd = -1;

static pthread_t heartbeat_thread;
static atomic_bool heartbeat_running = false;
static bool heartbeat_started = false;

static bool serial_enabled(void)
{
    const char *value = getenv("NETGUARD_SERIAL_ENABLED");

    return value == NULL || strcmp(value, "1") == 0;
}

static int transmit_stm32(bool heartbeat,
                          char event,
                          const char *src_ip)
{
    int result = -1;

    pthread_mutex_lock(&tx_mutex);

    if (stm32_fd < 0)
        stm32_fd = serial_open(STM32_SERIAL_DEVICE);

    if (stm32_fd >= 0)
    {
        if (heartbeat)
            result = serial_send_heartbeat(stm32_fd);
        else
            result = serial_send_security_event(
                stm32_fd, event, src_ip);

        if (result < 0)
        {
            serial_close(stm32_fd);
            stm32_fd = -1;
        }
    }

    pthread_mutex_unlock(&tx_mutex);

    return result;
}

static void *heartbeat_worker(void *arg)
{
    (void)arg;

    const struct timespec interval = {1, 0};

    while (atomic_load(&heartbeat_running))
    {
        if (transmit_stm32(true, 0, NULL) == 0)
            printf("[UART] Heartbeat sent to STM32\n");
        else
            fprintf(stderr, "[UART] Heartbeat failed\n");

        nanosleep(&interval, NULL);
    }

    return NULL;
}

int notification_start(void)
{
    if (!serial_enabled())
        return 0;
    const char *enabled = getenv("NETGUARD_HEARTBEAT");

    if (!enabled || strcmp(enabled, "1") != 0)
        return 0;

    atomic_store(&heartbeat_running, true);

    if (pthread_create(&heartbeat_thread, NULL,
                       heartbeat_worker, NULL) != 0)
    {
        atomic_store(&heartbeat_running, false);
        return -1;
    }

    heartbeat_started = true;

    printf("[UART] Heartbeat thread started\n");

    return 0;
}

void notification_stop(void)
{
    atomic_store(&heartbeat_running, false);

    if (heartbeat_started)
    {
        pthread_join(heartbeat_thread, NULL);
        heartbeat_started = false;
    }

    pthread_mutex_lock(&tx_mutex);

    serial_close(stm32_fd);
    stm32_fd = -1;

    pthread_mutex_unlock(&tx_mutex);
}

void notify_stm32(const char *alert_type, const char *src_ip)
{
    if (!serial_enabled())
        return;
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


    if (transmit_stm32(false, event, src_ip) == 0)
        printf("[UART] Event %c sent to STM32\n", event);
    else
        fprintf(stderr, "[UART] Event transmission failed\n");

}
