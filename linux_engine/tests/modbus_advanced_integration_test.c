#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "config.h"
#include "modbus_inspection.h"

static int passed = 0;
static int failed = 0;
static unsigned int alerts = 0;
static char last_alert[128];

static time_t test_time = 100;

/* Deterministic clock for rate testing */
int __real_clock_gettime(clockid_t id,
                         struct timespec *ts);

int __wrap_clock_gettime(clockid_t id,
                         struct timespec *ts)
{
    if (id == CLOCK_MONOTONIC)
    {
        ts->tv_sec = test_time;
        ts->tv_nsec = 0;
        return 0;
    }

    return __real_clock_gettime(id, ts);
}

/* Mock STM32 notification */
void notify_stm32(const char *alert_type,
                  const char *src_ip)
{
    alerts++;

    snprintf(last_alert, sizeof(last_alert),
             "%s", alert_type);

    printf("[MOCK UART] %s | %s\n",
           alert_type, src_ip);
}

static void check(const char *name, int condition)
{
    if (condition)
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

static void request(const uint8_t *data,
                    unsigned int size,
                    const char *ip)
{
    inspect_modbus(data, size,
                   40000, MODBUS_TCP_PORT, ip);
}

int main(void)
{
    uint8_t valid[] =
        {0,1,0,0,0,6,1,3,0,0,0,4};

    uint8_t denied[] =
        {0,2,0,0,0,6,1,3,0,4,0,1};

    uint8_t combined[24];
    uint8_t wrong_unit[12];
    uint8_t invalid[12];

    unsigned int before;

    printf("\n===== ADVANCED MODBUS INTEGRATION =====\n");

    before = alerts;
    request(valid, sizeof(valid), "127.0.0.1");

    check("Authorized read", alerts == before);

    before = alerts;
    request(denied, sizeof(denied), "127.0.0.1");

    check("Unauthorized register detected",
          alerts == before + 1);

    memcpy(combined, denied, 12);
    memcpy(combined + 12, denied, 12);

    before = alerts;
    request(combined, sizeof(combined), "127.0.0.1");

    check("Multiple frames inspected",
          alerts == before + 2);

    memcpy(wrong_unit, valid, sizeof(valid));
    wrong_unit[6] = 2;

    before = alerts;
    request(wrong_unit, sizeof(wrong_unit),
            "127.0.0.1");

    check("Unauthorized Unit ID detected",
          alerts == before + 1);

    before = alerts;
    request(valid, sizeof(valid), "198.51.100.50");

    check("Untrusted source detected",
          alerts == before + 1);

    before = alerts;
    request(valid, 7, "127.0.0.1");

    check("Incomplete frame safely ignored",
          alerts == before);

    memcpy(invalid, valid, sizeof(valid));
    invalid[3] = 1;

    before = alerts;
    request(invalid, sizeof(invalid), "127.0.0.1");

    check("Invalid protocol safely rejected",
          alerts == before);

    uint8_t response[] =
        {0,1,0,0,0,5,1,3,2,0,25};

    before = alerts;

    inspect_modbus(response, sizeof(response),
                   MODBUS_TCP_PORT, 40000,
                   "127.0.0.1");

    check("PLC response handled correctly",
          alerts == before);

    /* Begin a fresh monitoring window */
    test_time += 5;
    before = alerts;

    for (int i = 0; i < MODBUS_RATE_LIMIT; i++)
    {
        request(valid, sizeof(valid), "127.0.0.1");
    }

    int normal_rate = (alerts == before);

    request(valid, sizeof(valid), "127.0.0.1");

    check("Rate violation detected",
          normal_rate &&
          alerts == before + 1 &&
          strcmp(last_alert,
                 "Modbus Request Rate Exceeded") == 0);

    request(valid, sizeof(valid), "127.0.0.1");

    check("Repeated rate alert suppressed",
          alerts == before + 1);

    printf("\n===== TEST SUMMARY =====\n");
    printf("Passed: %d\n", passed);
    printf("Failed: %d\n", failed);

    return failed ? 1 : 0;
}
