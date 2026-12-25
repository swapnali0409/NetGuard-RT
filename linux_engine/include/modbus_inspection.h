
#ifndef MODBUS_INSPECTION_H
#define MODBUS_INSPECTION_H

#include <stdint.h>

void inspect_modbus(const uint8_t *payload,
                    unsigned int payload_len,
                    unsigned int src_port,
                    unsigned int dst_port,
                    const char *src_ip);

#endif
