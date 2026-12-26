#ifndef MODBUS_RATE_H
#define MODBUS_RATE_H

#include <stdint.h>

typedef enum
{
    MODBUS_RATE_NORMAL = 0,
    MODBUS_RATE_ALERT,
    MODBUS_RATE_SUPPRESSED,
    MODBUS_RATE_UNAVAILABLE
} ModbusRateResult;

ModbusRateResult modbus_rate_check(const char *src_ip);

ModbusRateResult modbus_rate_check_at(
    const char *src_ip,
    uint64_t now_ms);

#endif
