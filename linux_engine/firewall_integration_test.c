#define main ips_original_main
#include "ips_engine.c"
#undef main

int main(void)
{
    printf("\n===== SIMULATION TEST =====\n");

    block_ip("192.168.1.50");

    printf("\n===== PROTECTED IP TEST =====\n");

    if (enforce_lab_block("192.168.1.1") != -1)
        return 1;

    printf("\n===== LAB FIREWALL TEST =====\n");

    if (enforce_lab_block("192.0.2.2") != 0)
    {
        printf("[FAIL] Firewall integration\n");
        return 1;
    }

    printf("[PASS] Firewall integration\n");

    return 0;
}
