#include "modbus_frame.h"

ModbusFrameStatus modbus_frame_next(
    const uint8_t *data,
    size_t size,
    size_t *frame_length)
{
    if (frame_length == NULL)
        return MODBUS_FRAME_INVALID;

    *frame_length = 0;

    if (size == 0)
        return MODBUS_FRAME_END;

    if (data == NULL)
        return MODBUS_FRAME_INVALID;

    if (size < 6)
        return MODBUS_FRAME_NEED_MORE;

    uint16_t protocol =
        ((uint16_t)data[2] << 8) | data[3];

    uint16_t length =
        ((uint16_t)data[4] << 8) | data[5];

    if (protocol != 0 ||
        length < 2 ||
        length > 254)
    {
        return MODBUS_FRAME_INVALID;
    }

    size_t total = (size_t)length + 6;

    if (size < total)
        return MODBUS_FRAME_NEED_MORE;

    *frame_length = total;

    return MODBUS_FRAME_READY;
}
