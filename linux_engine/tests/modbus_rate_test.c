#include <stdio.h>
#include "config.h"
#include "modbus_rate.h"

static int passed = 0;
static int failed = 0;

void report(const char *name, int result)
{
    if (result)
    {
        printf("[PASS] %s\n", name);
        passed++;
    }
    else
    {
        printf("[FAIL] %s\n", name);
        failed++;
    }
}

int main(void)
{
    const char *ip = "198.51.100.10";
    uint64_t now = 1000;
    int normal = 1;

    printf("===== MODBUS RATE MONITOR TEST =====\n");

    for (int i = 0; i < MODBUS_RATE_LIMIT; i++)
    {
        if (modbus_rate_check_at(ip, now) !=
            MODBUS_RATE_NORMAL)
        {
            normal = 0;
        }
    }

    report("Normal request rate", normal);

    report("Rate threshold exceeded",
        modbus_rate_check_at(ip, now) ==
        MODBUS_RATE_ALERT);

    report("Repeated alert suppression",
        modbus_rate_check_at(ip, now) ==
        MODBUS_RATE_SUPPRESSED);

    report("Independent source tracking",
        modbus_rate_check_at("198.51.100.20", now) ==
        MODBUS_RATE_NORMAL);

    report("Monitoring window reset",
        modbus_rate_check_at(
            ip, now + MODBUS_RATE_WINDOW_MS) ==
        MODBUS_RATE_NORMAL);

    report("Invalid IP handling",
        modbus_rate_check_at("invalid-ip", now) ==
        MODBUS_RATE_UNAVAILABLE);

    printf("\n===== RESOURCE LIMIT TEST =====\n");

    int filled = 1;
    char address[16];

    for (int i = 1; i <= MAX_MODBUS_SOURCES; i++)
    {
        snprintf(address, sizeof(address),
                 "198.51.100.%d", i);

        if (modbus_rate_check_at(address, 5000) !=
            MODBUS_RATE_NORMAL)
            filled = 0;
    }

    report("Source table capacity", filled);

    report("Full source table handling",
        modbus_rate_check_at("203.0.113.1", 5000) ==
        MODBUS_RATE_UNAVAILABLE);

    report("Expired entry reuse",
        modbus_rate_check_at(
            "203.0.113.1",
            5000 + MODBUS_RATE_WINDOW_MS) ==
        MODBUS_RATE_NORMAL);

    printf("\nPassed: %d\n", passed);
    printf("Failed: %d\n", failed);

    return failed != 0;
}
