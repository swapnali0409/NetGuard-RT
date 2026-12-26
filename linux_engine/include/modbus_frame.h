#ifndef MODBUS_FRAME_H
#define MODBUS_FRAME_H

#include <stdint.h>
#include <stddef.h>

typedef enum
{
    MODBUS_FRAME_READY = 0,
    MODBUS_FRAME_NEED_MORE,
    MODBUS_FRAME_INVALID,
    MODBUS_FRAME_END
} ModbusFrameStatus;

ModbusFrameStatus modbus_frame_next(
    const uint8_t *data,
    size_t size,
    size_t *frame_length);

#endif
