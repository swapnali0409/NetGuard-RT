#include <unistd.h>

#define main ips_original_main
#include "ips_engine.c"
#undef main

int main(void)
{
    printf("\n===== MULTIPLE NORMAL SOURCES =====\n");

    for (int i = 0; i < 4; i++)
    {
        detect_icmp_flood(8, "192.168.1.10");
        detect_icmp_flood(8, "192.168.1.20");
        detect_icmp_flood(8, "192.168.1.30");
    }

    printf("\n===== SINGLE SOURCE FLOOD TEST =====\n");

    for (int i = 0; i < 15; i++)
    {
        detect_icmp_flood(8, "192.168.1.40");
    }

    printf("\n===== ICMP REPLY TEST =====\n");

    detect_icmp_flood(0, "192.168.1.50");

    printf("\n===== COUNTER RESET TEST =====\n");

    sleep(2);

    detect_icmp_flood(8, "192.168.1.40");

    printf("\n===== TEST COMPLETED =====\n");

    return 0;
}
