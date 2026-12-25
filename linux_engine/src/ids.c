
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include "ids.h"
#include "ips.h"
#include "logger.h"

#define MAX_SOURCES 32
#define MAX_PORTS 100
#define PORT_THRESHOLD 5
#define TIME_WINDOW 5
#define MAX_ICMP_SOURCES 32
#define ICMP_THRESHOLD 10
typedef struct
{
char src_ip[INET_ADDRSTRLEN];
unsigned int count;
time_t window_start;
int active;
}ICMPTracker;

static ICMPTracker icmp_trackers[MAX_ICMP_SOURCES] = {0};

typedef struct
{
char src_ip[16];
unsigned int ports[MAX_PORTS];
unsigned int count;
time_t start_time;
int active;
}PortTracker;

static PortTracker trackers[MAX_SOURCES] ={0};

/* TCP Attack Detection*/

void  detect_tcp_attack(unsigned char flags, const char *src_ip)
{
if((flags & 0x03) == 0x03)
{
printf("[ALERT] Suspicious SYN + FIN\n");
log_alert("Suspicious SYN+FIN", src_ip);
block_ip(src_ip);
}
else if((flags & 0x06) == 0x06)
{
printf("[ALERT] Suspicious SYN+RST\n");
log_alert("Suspicious SYN+RST", src_ip);
    block_ip(src_ip);
}
else if(flags == 0)
{
printf("[ALERT] NULL TCP flags detection\n");
log_alert("NULL TCP Flags",src_ip);
    block_ip(src_ip);
}
else if((flags & 0x3F)==0x29)
{
printf("[ALERT] Possible Xmas scan\n");
log_alert("Possible Xmas Scan",src_ip);
    block_ip(src_ip);
}
}

void detect_icmp_flood(unsigned char type,
                       const char *src_ip)
{
    if (type != 8)
        return;

    time_t now = time(NULL);

    int index = -1;
    int free_index = -1;

    for (int i = 0; i < MAX_ICMP_SOURCES; i++)
    {
        if (icmp_trackers[i].active &&
            now != icmp_trackers[i].window_start)
        {
            icmp_trackers[i].active = 0;
        }

        if (icmp_trackers[i].active &&
            strcmp(icmp_trackers[i].src_ip, src_ip) == 0)
        {
            index = i;
            break;
        }

        if (!icmp_trackers[i].active &&
            free_index == -1)
        {
            free_index = i;
        }
    }

    if (index == -1)
    {
        if (free_index == -1)
        {
            printf("[IDS] ICMP tracker is full\n");
            return;
        }

        index = free_index;

        snprintf(icmp_trackers[index].src_ip,
                 sizeof(icmp_trackers[index].src_ip),
                 "%s", src_ip);

        icmp_trackers[index].count = 0;
        icmp_trackers[index].window_start = now;
        icmp_trackers[index].active = 1;
    }

    ICMPTracker *t = &icmp_trackers[index];

    t->count++;

    printf("ICMP Request Count: %u | Source: %s\n",
           t->count, src_ip);

    if (t->count == ICMP_THRESHOLD + 1)
    {
        printf("[ALERT] Possible ICMP Flood Detected!\n");

        log_alert("Possible ICMP Flood", src_ip);

        block_ip(src_ip);
    }
}
  
void detect_port_scan(const char *src_ip,
                      unsigned int dst_port)
{
    time_t now = time(NULL);
    int index = -1;
    int free_index = -1;

    for (int i = 0; i < MAX_SOURCES; i++)
    {
        if (trackers[i].active &&
            now - trackers[i].start_time >= TIME_WINDOW)
        {
            trackers[i].active = 0;
        }

        if (trackers[i].active &&
            strcmp(trackers[i].src_ip, src_ip) == 0)
        {
            index = i;
            break;
        }

        if (!trackers[i].active && free_index == -1)
        {
            free_index = i;
        }
    }

    if (index == -1)
    {
        if (free_index == -1)
        {
            printf("[WARNING] Tracker table full\n");
            return;
        }

        index = free_index;

        snprintf(trackers[index].src_ip,
                 sizeof(trackers[index].src_ip),
                 "%s", src_ip);

        trackers[index].count = 0;
        trackers[index].start_time = now;
        trackers[index].active = 1;
    }

    PortTracker *t = &trackers[index];

    for (unsigned int i = 0; i < t->count; i++)
    {
        if (t->ports[i] == dst_port)
            return;
    }

    if (t->count < MAX_PORTS)
    {
        t->ports[t->count] = dst_port;
        t->count++;
    }

    printf("Distinct Ports: %u | Source: %s\n",
           t->count, src_ip);

    if (t->count == PORT_THRESHOLD + 1)
    {
        printf("[ALERT] Possible Port Scan Detected!\n");
        printf("Suspicious Source IP: %s\n", src_ip);
log_alert("Possible Port Scan", src_ip);
block_ip(src_ip);

    }
}
