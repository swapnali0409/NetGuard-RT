#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

uint16_t read_u16(const uint8_t *data)
{
    return ((uint16_t)data[0] << 8) | data[1];
}

void parse_modbus(const uint8_t *data,
                  size_t size,
                  int is_request)
{
    if (size < 8)
    {
        printf("Invalid Modbus packet\n");
        return;
    }

    uint16_t transaction_id = read_u16(data);
    uint16_t protocol_id = read_u16(data + 2);
    uint16_t length = read_u16(data + 4);

    uint8_t unit_id = data[6];
    uint8_t function_code = data[7];

    if (protocol_id != 0)
    {
        printf("Not a Modbus TCP message\n");
        return;
    }

    if (length < 2 || length > 254 ||
        size != (size_t)length + 6)
    {
        printf("Invalid Modbus length\n");
        return;
    }

    printf("\n--- Modbus TCP Packet ---\n");

    printf("Transaction ID: %u\n", transaction_id);
    printf("Protocol ID: %u\n", protocol_id);
    printf("Length: %u\n", length);
    printf("Unit ID: %u\n", unit_id);
    printf("Function Code: 0x%02X\n", function_code);

    if (function_code == 0x03)
    {
        printf("Operation: Read Holding Registers\n");

        if (is_request)
        {
            if (size != 12)
            {
                printf("Invalid read request\n");
                return;
            }

            uint16_t address = read_u16(data + 8);
            uint16_t quantity = read_u16(data + 10);

            if (quantity < 1 || quantity > 125)
            {
                printf("Invalid register quantity\n");
                return;
            }

            printf("Start Address: %u\n", address);
            printf("Register Quantity: %u\n", quantity);
        }
        else
        {
            if (size < 9)
                return;

            uint8_t byte_count = data[8];

            if (byte_count < 2 || byte_count > 250 ||
                byte_count % 2 != 0 ||
                size != (size_t)byte_count + 9)
            {
                printf("Invalid response length\n");
                return;
            }

            printf("Register Values:\n");

            for (int i = 0; i < byte_count / 2; i++)
            {
                uint16_t value =
                    read_u16(data + 9 + i * 2);

                printf("Register %d: %u\n", i, value);
            }
        }
    }
}

int main(void)
{
    uint8_t request[] = {
        0x00, 0x01, 0x00, 0x00,
        0x00, 0x06, 0x01, 0x03,
        0x00, 0x00, 0x00, 0x04
    };

    uint8_t response[] = {
        0x00, 0x01, 0x00, 0x00,
        0x00, 0x0B, 0x01, 0x03,
        0x08, 0x00, 0x19, 0x00,
        0x3C, 0x05, 0xDC, 0x00,
        0x0C
    };

    printf("Testing Modbus Request\n");
    parse_modbus(request, sizeof(request), 1);

    printf("\nTesting Modbus Response\n");
    parse_modbus(response, sizeof(response), 0);

    return 0;
}
