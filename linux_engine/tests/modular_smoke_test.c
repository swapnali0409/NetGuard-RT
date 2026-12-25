#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>

#include "config.h"
#include "ids.h"
#include "modbus_inspection.h"
#include "notification.h"

static unsigned int alerts = 0;
static char last_alert[80];

void notify_stm32(const char *type, const char *ip)
{
    alerts++;

    snprintf(last_alert, sizeof(last_alert),
             "%s", type);

    printf("[MOCK UART] %s | %s\n", type, ip);
}

int main(void)
{
    uint8_t read_request[] = {
        0, 1, 0, 0, 0, 6,
        1, 3, 0, 0, 0, 4
    };

    uint8_t write_request[] = {
        0, 2, 0, 0, 0, 6,
        1, 6, 0, 0, 0, 1
    };

    puts("\n===== TEST 1: TCP RULE =====");

    detect_tcp_attack(0x03, "198.51.100.10");

    assert(alerts == 1);
    assert(strcmp(last_alert,
           "Suspicious SYN+FIN") == 0);

    puts("[PASS] TCP detection");

    puts("\n===== TEST 2: PORT SCAN RULE =====");

    for (unsigned int i = 0;
         i <= PORT_THRESHOLD; i++)
    {
        detect_port_scan("198.51.100.20", 8000 + i);
    }

    assert(alerts == 2);
    assert(strcmp(last_alert,
           "Possible Port Scan") == 0);

    puts("[PASS] Port scan detection");

    puts("\n===== TEST 3: ICMP RULE =====");

    for (unsigned int i = 0;
         i < 3 * (ICMP_THRESHOLD + 1) &&
         alerts == 2; i++)
    {
        detect_icmp_flood(8, "198.51.100.30");
    }

    assert(alerts == 3);
    assert(strcmp(last_alert,
           "Possible ICMP Flood") == 0);

    puts("[PASS] ICMP detection");

    puts("\n===== TEST 4: ALLOWED MODBUS READ =====");

    inspect_modbus(read_request,
                   sizeof(read_request),
                   42000, MODBUS_TCP_PORT,
                   "198.51.100.40");

    assert(alerts == 3);

    puts("[PASS] Modbus read allowed");

    puts("\n===== TEST 5: MODBUS POLICY VIOLATION =====");

    inspect_modbus(write_request,
                   sizeof(write_request),
                   42000, MODBUS_TCP_PORT,
                   "198.51.100.40");

    assert(alerts == 4);
    assert(strcmp(last_alert,
           "Modbus Policy Violation") == 0);

    puts("[PASS] Modbus violation detected");

    puts("\n===== ALL 5 TESTS PASSED =====");

    return 0;
}
