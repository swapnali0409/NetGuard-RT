#include <stdio.h>
#include <stdint.h>
#include "modbus_security.h"

int main(void)
{
    uint8_t request[] = {
        0x00, 0x01, 0x00, 0x00,
        0x00, 0x06, 0x01, 0x06,
        0x00, 0x00, 0x00, 0x32
    };

    printf("Simulated Modbus Write Request\n");

    uint8_t function_code = request[7];

    int result = check_modbus_security(function_code);

    if (result == 1)
    {
        printf("Security Test: PASSED\n");
        return 0;
    }

    printf("Security Test: FAILED\n");

    return 1;
}
