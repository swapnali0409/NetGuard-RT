#include <stdio.h>
#include "config.h"
#include "modbus.h"
#include "modbus_security.h"
#include "modbus_rate.h"
#include "modbus_frame.h"
#include "modbus_inspection.h"
#include "logger.h"
#include "ips.h"

static void inspect_modbus_frame(
    const uint8_t *payload,
    size_t payload_len,
    int is_request,
    const char *src_ip)
{
    ModbusValidation result =
        modbus_validate(payload,
                        payload_len,
                        is_request);

    if (result != MODBUS_VALID)
    {
        printf("[MODBUS] Validation failed | Source: %s\n",
               src_ip);
        return;
    }

    printf("\n[MODBUS] Industrial Traffic Detected\n");

    parse_modbus(payload, payload_len, is_request);

    if (!is_request)
        return;

    uint8_t unit_id = payload[6];

    if (!modbus_device_allowed(src_ip, unit_id))
    {
        printf("[ALERT] Unapproved Modbus client or unit\n");

        log_alert("Modbus Policy Violation", src_ip);
        block_ip(src_ip);
        return;
    }

    ModbusRateResult rate =
        modbus_rate_check(src_ip);

    if (rate == MODBUS_RATE_ALERT)
    {
        log_alert("Modbus Request Rate Exceeded", src_ip);
    }
    else if (rate == MODBUS_RATE_UNAVAILABLE)
    {
        fprintf(stderr,
                "[MODBUS] Rate monitoring unavailable\n");
    }

    ModbusPolicyDecision decision =
        check_modbus_request(payload, payload_len);

    if (decision == MODBUS_POLICY_DENY)
    {
        log_alert("Modbus Policy Violation", src_ip);
        block_ip(src_ip);
    }
}

void inspect_modbus(const uint8_t *payload,
                    unsigned int payload_len,
                    unsigned int src_port,
                    unsigned int dst_port,
                    const char *src_ip)
{
    if (src_port != MODBUS_TCP_PORT &&
        dst_port != MODBUS_TCP_PORT)
        return;

    if (payload == NULL ||
        payload_len == 0 ||
        src_ip == NULL)
        return;

    int is_request =
        (dst_port == MODBUS_TCP_PORT);

    size_t offset = 0;

    while (offset < payload_len)
    {
        size_t frame_length = 0;

        ModbusFrameStatus status =
            modbus_frame_next(
                payload + offset,
                payload_len - offset,
                &frame_length);

        if (status == MODBUS_FRAME_NEED_MORE)
        {
            printf("[MODBUS] Incomplete TCP payload\n");
            break;
        }

        if (status != MODBUS_FRAME_READY)
        {
            printf("[MODBUS] Invalid or unrecognized frame\n");
            break;
        }

        inspect_modbus_frame(
            payload + offset,
            frame_length,
            is_request,
            src_ip);

        offset += frame_length;
    }
}
