#define main original_engine_main
#include "modbus_engine.c"
#undef main

int main(void)
{
    uint8_t read_request[] = {
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x06,
        0x01, 0x03,
        0x00, 0x00,
        0x00, 0x04
    };

    uint8_t write_request[] = {
        0x00, 0x02,
        0x00, 0x00,
        0x00, 0x06,
        0x01, 0x06,
        0x00, 0x00,
        0x00, 0x19
    };

    printf("\n===== TEST 1: ALLOWED READ =====\n");

    inspect_modbus(
        read_request,
        sizeof(read_request),
        45000,
        1502,
        "10.10.10.20"
    );

    printf("\n===== TEST 2: UNAUTHORIZED WRITE =====\n");

    inspect_modbus(
        write_request,
        sizeof(write_request),
        45001,
        1502,
        "10.10.10.25"
    );

    return 0;
}
