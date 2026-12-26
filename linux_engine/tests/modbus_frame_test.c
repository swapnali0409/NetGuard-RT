#include <stdio.h>
#include <string.h>
#include "modbus_frame.h"

static int passed = 0;
static int failed = 0;

void test(const char *name,
          const uint8_t *data,
          size_t size,
          ModbusFrameStatus expected,
          size_t expected_length)
{
    size_t length = 0;

    ModbusFrameStatus result =
        modbus_frame_next(data, size, &length);

    if (result == expected &&
        length == expected_length)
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
    uint8_t frame[] = {
        0, 1, 0, 0, 0, 6,
        1, 3, 0, 0, 0, 4
    };

    uint8_t combined[24];
    uint8_t invalid[12];

    memcpy(combined, frame, 12);
    memcpy(combined + 12, frame, 12);

    printf("===== MODBUS FRAMING TEST =====\n");

    test("Single complete frame",
         frame, 12, MODBUS_FRAME_READY, 12);

    test("Combined payload: first frame",
         combined, 24, MODBUS_FRAME_READY, 12);

    test("Combined payload: second frame",
         combined + 12, 12, MODBUS_FRAME_READY, 12);

    test("Incomplete header",
         frame, 4, MODBUS_FRAME_NEED_MORE, 0);

    test("Incomplete message",
         frame, 10, MODBUS_FRAME_NEED_MORE, 0);

    test("Incomplete second message",
         combined + 12, 8, MODBUS_FRAME_NEED_MORE, 0);

    memcpy(invalid, frame, 12);
    invalid[3] = 1;

    test("Invalid protocol identifier",
         invalid, 12, MODBUS_FRAME_INVALID, 0);

    memcpy(invalid, frame, 12);
    invalid[5] = 1;

    test("Invalid message length",
         invalid, 12, MODBUS_FRAME_INVALID, 0);

    test("Empty payload",
         frame, 0, MODBUS_FRAME_END, 0);

    test("NULL input",
         NULL, 12, MODBUS_FRAME_INVALID, 0);

    printf("\nPassed: %d\n", passed);
    printf("Failed: %d\n", failed);

    return failed != 0;
}
