#include <stdio.h>
#include "modbus_security.h"

int check_modbus_security(uint8_t function_code)
{
    switch (function_code)
    {
        case 0x01:
        case 0x02:
        case 0x03:
        case 0x04:
            printf("[SECURITY] Allowed Read Operation\n");
            return 0;

        case 0x05:
        case 0x06:
        case 0x0F:
        case 0x10:
            printf("[ALERT] Unauthorized Modbus Write Request\n");
            printf("[ALERT] Function Code: 0x%02X\n",
                   function_code);
            return 1;

        default:
            printf("[ALERT] Function Code Outside Policy: 0x%02X\n",
                   function_code);
            return 1;
    }
}
