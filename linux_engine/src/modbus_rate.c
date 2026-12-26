#include <time.h>
#include <stddef.h>
#include <arpa/inet.h>
#include "config.h"
#include "modbus_rate.h"

typedef struct
{
    struct in_addr ip;
    uint64_t window_start;
    unsigned int count;
    int active;
} ModbusRateEntry;

static ModbusRateEntry sources[MAX_MODBUS_SOURCES];

static int expired(const ModbusRateEntry *entry,
                   uint64_t now_ms)
{
    return now_ms < entry->window_start ||
           now_ms - entry->window_start >=
           MODBUS_RATE_WINDOW_MS;
}

ModbusRateResult modbus_rate_check_at(
    const char *src_ip,
    uint64_t now_ms)
{
    struct in_addr address;

    if (src_ip == NULL ||
        inet_pton(AF_INET, src_ip, &address) != 1)
        return MODBUS_RATE_UNAVAILABLE;

    ModbusRateEntry *entry = NULL;
    ModbusRateEntry *free_slot = NULL;

    for (int i = 0; i < MAX_MODBUS_SOURCES; i++)
    {
        if (sources[i].active &&
            sources[i].ip.s_addr == address.s_addr)
        {
            entry = &sources[i];
            break;
        }

        if (free_slot == NULL &&
            (!sources[i].active ||
             expired(&sources[i], now_ms)))
        {
            free_slot = &sources[i];
        }
    }

    if (entry == NULL)
    {
        if (free_slot == NULL)
            return MODBUS_RATE_UNAVAILABLE;

        entry = free_slot;

        entry->ip = address;
        entry->active = 1;
        entry->window_start = now_ms;
        entry->count = 0;
    }

    if (expired(entry, now_ms))
    {
        entry->window_start = now_ms;
        entry->count = 0;
    }

    if (entry->count < MODBUS_RATE_LIMIT)
    {
        entry->count++;
        return MODBUS_RATE_NORMAL;
    }

    if (entry->count == MODBUS_RATE_LIMIT)
    {
        entry->count++;
        return MODBUS_RATE_ALERT;
    }

    return MODBUS_RATE_SUPPRESSED;
}

ModbusRateResult modbus_rate_check(const char *src_ip)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return MODBUS_RATE_UNAVAILABLE;

    uint64_t milliseconds =
        (uint64_t)now.tv_sec * 1000 +
        (uint64_t)now.tv_nsec / 1000000;

    return modbus_rate_check_at(src_ip, milliseconds);
}
