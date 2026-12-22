#include <stdio.h>
#include "modbus_security.h"

int main(void)
{
    printf("\nTest 1: Read Holding Registers\n");
    check_modbus_security(0x03);

    printf("\nTest 2: Write Single Register\n");
    check_modbus_security(0x06);

    printf("\nTest 3: Write Multiple Registers\n");
    check_modbus_security(0x10);

    printf("\nTest 4: Write Single Coil\n");
    check_modbus_security(0x05);

    printf("\nTest 5: Function Outside Policy\n");
    check_modbus_security(0x45);

    return 0;
}
