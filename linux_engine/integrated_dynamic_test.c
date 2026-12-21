#define main integrated_original_main
#include "integrated_engine.c"
#undef main

int main(void)
{
    printf("\n===== DYNAMIC INTEGRATION TEST =====\n");

    printf("\nTest 1: Suspicious TCP Flags\n");
    detect_tcp_attack(0x03, "10.10.10.25");

    sleep(3);

    printf("\nTest 2: ICMP Flood\n");

    for (int i = 0; i < 15; i++)
    {
        detect_icmp_flood(8, "10.20.20.35");
    }

    sleep(3);

    printf("\nTest 3: Port Scan\n");

    for (int port = 10001; port <= 10006; port++)
    {
        detect_port_scan("10.30.30.45", port);
    }

    printf("\n===== TEST COMPLETED =====\n");

    return 0;
}
