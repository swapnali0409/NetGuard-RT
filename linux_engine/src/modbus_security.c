#include <string.h>
#include <stdio.h>
#include "modbus.h"
#include "modbus_security.h"

typedef struct
{
    uint8_t function_code;
    uint16_t start_address;
    uint16_t end_address;
} ModbusRule;

static const ModbusRule rules[] =
{
    {0x03, 0, 3}
};

int check_modbus_security(uint8_t function_code)
{
    if (function_code >= 0x01 &&
        function_code <= 0x04)
        return 0;

    return 1;
}

ModbusPolicyDecision check_modbus_request(
    const uint8_t *data,
    size_t size)
{
    if (modbus_validate(data, size, 1) != MODBUS_VALID)
        return MODBUS_POLICY_UNINSPECTED;

    uint8_t function = data[7];

    if (check_modbus_security(function))
    {
        printf("[ALERT] Function code denied: 0x%02X\n",
               function);

        return MODBUS_POLICY_DENY;
    }

    uint16_t address =
        ((uint16_t)data[8] << 8) | data[9];

    uint16_t quantity =
        ((uint16_t)data[10] << 8) | data[11];

    uint32_t end =
        (uint32_t)address + quantity - 1;

    size_t rule_count =
        sizeof(rules) / sizeof(rules[0]);

    for (size_t i = 0; i < rule_count; i++)
    {
        if (function == rules[i].function_code &&
            address >= rules[i].start_address &&
            end <= rules[i].end_address)
        {
            printf("[SECURITY] Authorized register access\n");
            return MODBUS_POLICY_ALLOW;
        }
    }

    printf("[ALERT] Unauthorized register access\n");
    printf("Function: 0x%02X\n", function);
    printf("Start address: %u\n", address);
    printf("Quantity: %u\n", quantity);

    return MODBUS_POLICY_DENY;
}
typedef struct
{
    const char *ip;
    uint8_t unit_id;
} TrustedDevice;

static const TrustedDevice trusted_devices[] =
{
    {"127.0.0.1", 1}
};

int modbus_device_allowed(const char *src_ip,
                          uint8_t unit_id)
{
    if (src_ip == NULL)
        return 0;

    size_t count = sizeof(trusted_devices) /
                   sizeof(trusted_devices[0]);

    for (size_t i = 0; i < count; i++)
    {
        if (strcmp(src_ip, trusted_devices[i].ip) == 0 &&
            unit_id == trusted_devices[i].unit_id)
        {
            return 1;
        }
    }

    return 0;
}
