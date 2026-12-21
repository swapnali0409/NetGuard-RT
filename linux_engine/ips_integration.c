#define main ips_original_main
#include "ips_engine.c"
#undef main
#include <unistd.h>
int main(void)
{
    printf("\n===== NORMAL TRAFFIC TEST =====\n");

    for (int i = 0; i < 8; i++)
    {
        detect_port_scan("192.168.1.10", 80);
    }

    printf("\n===== PORT SCAN TEST =====\n");

    for (unsigned int port = 10001; port <= 10006; port++)
    {
        detect_port_scan("192.168.1.50", port);
    }

    printf("\n===== DUPLICATE BLOCK TEST =====\n");

    block_ip("192.168.1.50");

    printf("\n===== PROTECTED IP TEST =====\n");

    block_ip("127.0.0.1");

    printf("\n===== TEST COMPLETED =====\n");
   printf("\n==== BLOCK EXPIRATION TEST ====\n");
printf("Waiting for block expiration...\n");
sleep(BLOCK_DURATION + 1);
remove_expired_ips();
    return 0;
}
