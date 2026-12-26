#include <stdio.h>
#include <string.h>
#include "modbus.h"

static int passed = 0;
static int failed = 0;

void run_test(const char *name,
              const uint8_t *data,
              size_t size,
              ModbusValidation expected)
{
    ModbusValidation result =
        modbus_validate(data, size, 1);

    if (result == expected)
    {
        printf("[PASS] %s\n", name);
        passed++;
    }
    else
    {
        printf("[FAIL] %s | Expected: %d | Got: %d\n",
               name, expected, result);
        failed++;
    }
}

int main(void)
{
    const uint8_t valid[] = {
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x06,
        0x01, 0x03,
        0x00, 0x00,
        0x00, 0x04
    };

    uint8_t packet[sizeof(valid)];

    printf("===== MODBUS VALIDATION TEST =====\n\n");

    run_test("Valid read request",
             valid, sizeof(valid), MODBUS_VALID);

    run_test("Incomplete frame",
             valid, 7, MODBUS_FRAME_UNCERTAIN);

    memcpy(packet, valid, sizeof(valid));
    packet[3] = 1;
    run_test("Invalid protocol ID",
             packet, sizeof(packet),
             MODBUS_INVALID_HEADER);

    memcpy(packet, valid, sizeof(valid));
    packet[5] = 255;
    run_test("Invalid MBAP length",
             packet, sizeof(packet),
             MODBUS_INVALID_HEADER);

    memcpy(packet, valid, sizeof(valid));
    packet[5] = 7;
    run_test("Payload length mismatch",
             packet, sizeof(packet),
             MODBUS_FRAME_UNCERTAIN);

    memcpy(packet, valid, sizeof(valid));
    packet[11] = 0;
    run_test("Zero register quantity",
             packet, sizeof(packet),
             MODBUS_INVALID_REQUEST);

    memcpy(packet, valid, sizeof(valid));
    packet[11] = 125;
    run_test("Maximum valid register quantity",
             packet, sizeof(packet),
             MODBUS_VALID);

    packet[11] = 126;
    run_test("Excessive register quantity",
             packet, sizeof(packet),
             MODBUS_INVALID_REQUEST);

    memcpy(packet, valid, sizeof(valid));
    packet[8] = 255;
    packet[9] = 255;
    packet[11] = 1;
    run_test("Valid final register address",
             packet, sizeof(packet),
             MODBUS_VALID);

    packet[11] = 2;
    run_test("Register address overflow",
             packet, sizeof(packet),
             MODBUS_INVALID_REQUEST);

    printf("\n===== TEST SUMMARY =====\n");
    printf("Passed: %d\n", passed);
    printf("Failed: %d\n", failed);

    return failed != 0;
}
