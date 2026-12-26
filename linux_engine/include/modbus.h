#ifndef MODBUS_H
#define MODBUS_H

#include <stdint.h>
#include <stddef.h>

typedef enum
{
    MODBUS_VALID = 0,
    MODBUS_FRAME_UNCERTAIN,
    MODBUS_INVALID_HEADER,
    MODBUS_INVALID_REQUEST
} ModbusValidation;

ModbusValidation modbus_validate(
    const uint8_t *data,
    size_t size,
    int is_request);

void parse_modbus(const uint8_t *data,
                  size_t size,
                  int is_request);

#endif
