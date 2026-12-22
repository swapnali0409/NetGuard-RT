#ifndef MODBUS_H
#define MODBUS_H

#include <stdint.h>
#include <stddef.h>

void parse_modbus(const uint8_t *data,
                  size_t size,
                  int is_request);

#endif
