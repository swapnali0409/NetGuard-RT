#include <stdio.h>
#include <unistd.h>

#define main integrated_original_main
#include "integrated_engine.c"
#undef main

int main(void)
{
    printf("\n===== NORMAL TCP TEST =====\n");

    detect_tcp_attack(0x02, "192.168.1.10");

    sleep(3);

    printf("\n===== SUSPICIOUS TCP TEST =====\n");

    detect_tcp_attack(0x03, "192.168.1.20");

    sleep(3);

    printf("\n===== ICMP FLOOD TEST =====\n");

    for (int i = 0; i < 15; i++)
    {
        detect_icmp_flood(8, "192.168.1.30");
    }

    sleep(3);

    printf("\n===== PORT SCAN TEST =====\n");

    for (unsigned int port = 10001;
         port <= 10006; port++)
    {
        detect_port_scan("192.168.1.40", port);
    }

    printf("\n===== TEST COMPLETED =====\n");

    return 0;
}
