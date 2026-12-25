#include "config.h"

#include <stdio.h>
#include "modbus.h"
#include "modbus_security.h"
#include "modbus_inspection.h"
#include "logger.h"
#include "ips.h"

void inspect_modbus(const uint8_t *payload,
                    unsigned int payload_len,
                    unsigned int src_port,
                    unsigned int dst_port,
                    const char *src_ip)
{
    if (src_port != MODBUS_TCP_PORT && dst_port != MODBUS_TCP_PORT)
        return;

    if (payload_len < 8)
        return;

    uint16_t protocol_id =
        ((uint16_t)payload[2] << 8) | payload[3];

    uint16_t length =
        ((uint16_t)payload[4] << 8) | payload[5];

    if (protocol_id != 0 ||
        length < 2 ||
        length > 254 ||
        payload_len != (unsigned int)length + 6)
        return;

    int is_request = (dst_port == MODBUS_TCP_PORT);

    printf("\n[MODBUS] Industrial Traffic Detected\n");

    parse_modbus(payload, payload_len, is_request);

    if (is_request)
    {
        uint8_t function_code = payload[7];

        if (check_modbus_security(function_code))
        {
            log_alert("Modbus Policy Violation", src_ip);

            block_ip(src_ip);
        }
    }
}
