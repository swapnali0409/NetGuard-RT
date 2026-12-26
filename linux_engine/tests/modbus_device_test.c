#include <stdio.h>
#include "modbus_security.h"

static int passed = 0;
static int failed = 0;

void test(const char *name,
          const char *ip,
          uint8_t unit_id,
          int expected)
{
    if (modbus_device_allowed(ip, unit_id) == expected)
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
    printf("===== TRUSTED DEVICE TEST =====\n");

    test("Trusted IP and Unit ID",
         "127.0.0.1", 1, 1);

    test("Trusted IP but unauthorized Unit ID",
         "127.0.0.1", 2, 0);

    test("Untrusted source IP",
         "198.51.100.50", 1, 0);

    test("Invalid IP address",
         "invalid-ip", 1, 0);

    test("NULL source IP",
         NULL, 1, 0);

    printf("\nPassed: %d\n", passed);
    printf("Failed: %d\n", failed);

    return failed != 0;
}
