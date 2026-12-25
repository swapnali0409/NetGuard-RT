
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <arpa/inet.h>
#include "ips.h"
#include "logger.h"
#include "firewall.h"

#define MAX_BLOCKED_IPS 10
#define BLOCK_DURATION 10
static pthread_mutex_t blocklist_mutex =
    PTHREAD_MUTEX_INITIALIZER;

static atomic_int expiration_running = 1;

static const char *const protected_ips[]=
{
"192.168.1.1",
"192.168.1.100",
"192.168.1.101"
};

#define PROTECTED_IP_COUNT \
      (sizeof(protected_ips) / sizeof(protected_ips[0]))

int is_protected_ip(const char *ip);

typedef struct
{
char ip[INET_ADDRSTRLEN];
time_t blocked_time;
int active;
}BlockedIP;

static BlockedIP blocklist[MAX_BLOCKED_IPS] = {0};

static void remove_expired_ips_locked(void)
{
    time_t now = time(NULL);

    for (int i = 0; i < MAX_BLOCKED_IPS; i++)
    {
        if (blocklist[i].active &&
            now - blocklist[i].blocked_time >= BLOCK_DURATION)
        {
            printf("[IPS] Simulated unblock: %s\n",
                   blocklist[i].ip);

            log_prevention("SIMULATED UNBLOCK",
                           blocklist[i].ip);

            blocklist[i].active = 0;
        }
    }
}

void remove_expired_ips(void)
{
    pthread_mutex_lock(&blocklist_mutex);

    remove_expired_ips_locked();

    pthread_mutex_unlock(&blocklist_mutex);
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

    if (is_protected_ip(ip))
    {
        printf("[IPS] Protected IP: %s - Blocking skipped\n",
               ip);

        log_prevention("BLOCK SKIPPED - PROTECTED IP", ip);

        return;
    }

    pthread_mutex_lock(&blocklist_mutex);

    remove_expired_ips_locked();

    for (int i = 0; i < MAX_BLOCKED_IPS; i++)
    {
        if (blocklist[i].active &&
            strcmp(blocklist[i].ip, ip) == 0)
        {
            printf("[IPS] Already blocked: %s\n", ip);

            pthread_mutex_unlock(&blocklist_mutex);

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

            log_prevention("SIMULATED BLOCK", ip);

            pthread_mutex_unlock(&blocklist_mutex);

            return;
        }
    }

    printf("[IPS] Blocklist is full\n");

    pthread_mutex_unlock(&blocklist_mutex);
}


int is_protected_ip(const char *ip)
{
    for (size_t i = 0; i < PROTECTED_IP_COUNT; i++)
    {
        if (strcmp(protected_ips[i], ip) == 0)
        {
            return 1;
        }
    }

    return 0;
}
void *expiration_thread(void *arg)
{
    (void)arg;

    printf("[IPS] Expiration thread started\n");

    while (atomic_load(&expiration_running))
    {
        remove_expired_ips();

        sleep(1);
    }

    printf("[IPS] Expiration thread stopped\n");

    return NULL;
}
int enforce_lab_block(const char *ip)
{
    if (ip == NULL)
        return -1;

    if (strcmp(ip, "192.0.2.2") != 0 ||
        is_protected_ip(ip))
    {
        printf("[IPS] Enforcement rejected\n");
        return -1;
    }

    if (firewall_block_lab(ip) != 0)
    {
        log_prevention("FIREWALL BLOCK FAILED", ip);
        return -1;
    }

    log_prevention("LAB FIREWALL BLOCK", ip);

    return 0;
}


void ips_stop_expiration(void)
{
    atomic_store(&expiration_running, 0);
}

void ips_cleanup(void)
{
    pthread_mutex_destroy(&blocklist_mutex);
}
