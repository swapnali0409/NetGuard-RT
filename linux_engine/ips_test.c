#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

void prevent_intrusion(const char *src_ip)
{
    struct in_addr addr;

    if (inet_pton(AF_INET, src_ip, &addr) != 1)
    {
        printf("[IPS] Invalid IP address\n");
        return;
    }

    if ((ntohl(addr.s_addr) >> 24) == 127)
    {
        printf("[IPS] Protected IP: %s\n", src_ip);
        printf("[IPS] Blocking not allowed\n");
        return;
    }

    printf("[IPS] Suspicious IP: %s\n", src_ip);
    printf("[IPS] Simulated blocking: %s\n", src_ip);
}

int main(void)
{
    printf("===== IPS DECISION ENGINE =====\n\n");

    prevent_intrusion("127.0.0.1");

    printf("\n");

    prevent_intrusion("192.168.1.50");

    printf("\n");

    prevent_intrusion("192.168.1.60");

    return 0;
}
