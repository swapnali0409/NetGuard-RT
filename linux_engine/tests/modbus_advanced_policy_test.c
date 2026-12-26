#include <stdio.h>
#include "modbus_security.h"

static int passed = 0;
static int failed = 0;

void test(const char *name,
          const uint8_t *data,
          size_t size,
          ModbusPolicyDecision expected)
{
    if (check_modbus_request(data, size) == expected)
    {
        printf("[PASS] %s\n\n", name);
        passed++;
    }
    else
    {
        printf("[FAIL] %s\n\n", name);
        failed++;
    }
}

int main(void)
{
    uint8_t packet[] = {
        0, 1, 0, 0, 0, 6,
        1, 3, 0, 0, 0, 4
    };

    test("Authorized registers 0-3",
         packet, sizeof(packet),
         MODBUS_POLICY_ALLOW);

    packet[9] = 3;
    packet[11] = 1;

    test("Authorized final register",
         packet, sizeof(packet),
         MODBUS_POLICY_ALLOW);

    packet[11] = 2;

    test("Request crosses authorized boundary",
         packet, sizeof(packet),
         MODBUS_POLICY_DENY);

    packet[9] = 4;
    packet[11] = 1;

    test("Unauthorized register address",
         packet, sizeof(packet),
         MODBUS_POLICY_DENY);

    packet[7] = 6;
    packet[9] = 0;

    test("Unauthorized write operation",
         packet, sizeof(packet),
         MODBUS_POLICY_DENY);

    packet[7] = 4;

    test("Unapproved read function",
         packet, sizeof(packet),
         MODBUS_POLICY_DENY);

    packet[7] = 3;
    packet[11] = 0;

    test("Invalid register quantity",
         packet, sizeof(packet),
         MODBUS_POLICY_UNINSPECTED);

    printf("===== TEST SUMMARY =====\n");
    printf("Passed: %d\n", passed);
    printf("Failed: %d\n", failed);

    return failed != 0;
}
