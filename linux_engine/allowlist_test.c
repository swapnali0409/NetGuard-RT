#define main ips_original_main
#include "ips_engine.c"
#undef main

int main(void)
{
    printf("\n===== LOCALHOST TEST =====\n");
    block_ip("127.0.0.1");

    printf("\n===== GATEWAY TEST =====\n");
    block_ip("192.168.1.1");

    printf("\n===== PLC TEST =====\n");
    block_ip("192.168.1.100");

    printf("\n===== SCADA TEST =====\n");
    block_ip("192.168.1.101");

    printf("\n===== UNLISTED IP TEST =====\n");
    block_ip("192.168.1.50");

    printf("\n===== TEST COMPLETED =====\n");

    return 0;
}
