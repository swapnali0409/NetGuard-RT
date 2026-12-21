#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>

#define MAX_BLOCKED_IPS 10
#define BLOCK_DURATION 10

typedef struct
{
    char ip[INET_ADDRSTRLEN];
    time_t blocked_time;
    int active;
} BlockedIP;

BlockedIP blocklist[MAX_BLOCKED_IPS] = {0};

void remove_expired_ips(void)
{
    time_t now = time(NULL);

    for (int i = 0; i < MAX_BLOCKED_IPS; i++)
    {
        if (blocklist[i].active &&
            now - blocklist[i].blocked_time >= BLOCK_DURATION)
        {
            printf("[IPS] Unblocked: %s\n", blocklist[i].ip);

            blocklist[i].active = 0;
        }
    }
}

void block_ip(const char *ip)
{
    struct in_addr addr;

    if (inet_pton(AF_INET, ip, &addr) != 1)
    {
        printf("[IPS] Invalid IP address\n");
        return;
    }

    if ((ntohl(addr.s_addr) >> 24) == 127)
    {
        printf("[IPS] Protected IP: %s\n", ip);
        return;
    }

    remove_expired_ips();

    for (int i = 0; i < MAX_BLOCKED_IPS; i++)
    {
        if (blocklist[i].active &&
            strcmp(blocklist[i].ip, ip) == 0)
        {
            printf("[IPS] Already blocked: %s\n", ip);
            return;
        }
    }

    for (int i = 0; i < MAX_BLOCKED_IPS; i++)
    {
        if (!blocklist[i].active)
        {
            snprintf(blocklist[i].ip,
                     sizeof(blocklist[i].ip), "%s", ip);

            blocklist[i].blocked_time = time(NULL);
            blocklist[i].active = 1;

            printf("[IPS] Simulated block: %s\n", ip);
            return;
        }
    }

    printf("[IPS] Blocklist is full\n");
}

void display_blocklist(void)
{
    remove_expired_ips();

    printf("\n===== ACTIVE BLOCKLIST =====\n");

    int count = 0;

    for (int i = 0; i < MAX_BLOCKED_IPS; i++)
    {
        if (blocklist[i].active)
        {
            printf("%s\n", blocklist[i].ip);
            count++;
        }
    }

    printf("Total blocked IPs: %d\n", count);
}

int main(void)
{
    block_ip("127.0.0.1");

    block_ip("192.168.1.50");
    block_ip("192.168.1.60");

    block_ip("192.168.1.50");

    display_blocklist();

    printf("\nWaiting for block expiration...\n");

    sleep(11);

    display_blocklist();

    return 0;
}
