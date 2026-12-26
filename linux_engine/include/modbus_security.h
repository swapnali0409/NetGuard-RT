#ifndef MODBUS_SECURITY_H
#define MODBUS_SECURITY_H

#include <stdint.h>
#include <stddef.h>

typedef enum
{
    MODBUS_POLICY_ALLOW = 0,
    MODBUS_POLICY_DENY,
    MODBUS_POLICY_UNINSPECTED
} ModbusPolicyDecision;

int check_modbus_security(uint8_t function_code);

ModbusPolicyDecision check_modbus_request(
    const uint8_t *data,
    size_t size);

int modbus_device_allowed(const char *src_ip,
                          uint8_t unit_id);

#endif
