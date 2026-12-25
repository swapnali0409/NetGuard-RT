#include "capture.h"
#include "ids.h"
#include "ips.h"
#include "logger.h"
#include "modbus.h"
#include "modbus_security.h"
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>
#include <stdatomic.h>
#include "firewall.h"
#include "serial.h"
#define MAX_SOURCES 32
#define MAX_PORTS 100
#define PORT_THRESHOLD 5
#define TIME_WINDOW 5
#define MAX_BLOCKED_IPS 10
#define BLOCK_DURATION 10
#define MAX_ICMP_SOURCES 32
#define ICMP_THRESHOLD 10

static pthread_mutex_t blocklist_mutex =
    PTHREAD_MUTEX_INITIALIZER;

static atomic_int expiration_running = 1;

void notify_stm32(const char *alert_type, const char *src_ip);
void detect_tcp_attack(unsigned char flags,const char *src_ip);
void detect_icmp_flood(unsigned char type,const char *src_ip);
void detect_port_scan(const char *src_ip, unsigned int dst_port);
void log_alert(const char *alert_type, const char *src_ip);
void block_ip(const char *ip);
void inspect_modbus(const uint8_t *payload, unsigned int payload_len, unsigned int src_port, unsigned int dst_port, const char *src_ip);
void log_prevention(const char *action, const char *ip);
void remove_expired_ips(void);

static void remove_expired_ips_locked(void);

void *expiration_thread(void *arg);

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
char src_ip[INET_ADDRSTRLEN];
unsigned int count;
time_t window_start;
int active;
}ICMPTracker;

static ICMPTracker icmp_trackers[MAX_ICMP_SOURCES] = {0};

typedef struct
{
char ip[INET_ADDRSTRLEN];
time_t blocked_time;
int active;
}BlockedIP;

static BlockedIP blocklist[MAX_BLOCKED_IPS] = {0};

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

/* Main function */

int main(int argc, char *argv[])
{
    if (argc > 1)
    {
        capture_set_filter(argv[1]);
    }

    pthread_t capture;
    pthread_t analysis;
    pthread_t expiration;

    printf("===== NetGuard-RT Engine =====\n");

    if (pthread_create(&expiration, NULL,
                       expiration_thread, NULL) != 0)
    {
        fprintf(stderr, "Expiration thread creation failed\n");
        return 1;
    }

    if (pthread_create(&analysis, NULL,
                       analysis_thread, NULL) != 0)
    {
        fprintf(stderr, "Analysis thread creation failed\n");

        atomic_store(&expiration_running, 0);
        pthread_join(expiration, NULL);

        return 1;
    }

    if (pthread_create(&capture, NULL,
                       capture_thread, NULL) != 0)
    {
        fprintf(stderr, "Capture thread creation failed\n");

        capture_signal_done();

        pthread_join(analysis, NULL);

        atomic_store(&expiration_running, 0);
        pthread_join(expiration, NULL);

        return 1;
    }

    pthread_join(capture, NULL);

    pthread_join(analysis, NULL);

    atomic_store(&expiration_running, 0);

    pthread_join(expiration, NULL);

    pthread_mutex_destroy(&blocklist_mutex);

    capture_cleanup();

    if (capture_failed())
    {
        printf("\nPacket capture failed\n");
        return 1;
    }

    printf("\nPacket processing completed\n");

    return 0;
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
void log_alert(const char *alert_type,
               const char *src_ip)
{
notify_stm32(alert_type, src_ip);
    FILE *file;

    time_t now = time(NULL);

    struct tm *time_info = localtime(&now);

    char timestamp[30];

    if (time_info == NULL)
        return;

    strftime(timestamp, sizeof(timestamp),
             "%Y-%m-%d %H:%M:%S", time_info);

    file = fopen("security_alerts.log", "a");

    if (file == NULL)
    {
        perror("Log file error");
        return;
    }

    fprintf(file, "[%s] [ALERT] %s | Source: %s\n",
            timestamp, alert_type, src_ip);

    fclose(file);
}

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


void log_prevention(const char *action, const char *ip)
{
    FILE *file;

    time_t now = time(NULL);
    struct tm time_info;
struct tm *t = localtime_r(&now, &time_info);

    char timestamp[30];

    if (t == NULL)
        return;

    strftime(timestamp, sizeof(timestamp),
             "%Y-%m-%d %H:%M:%S", t);

    file = fopen("prevention_events.log", "a");

    if (file == NULL)
    {
        perror("Prevention log error");
        return;
    }

    fprintf(file, "[%s] [IPS] %s | IP: %s\n",
            timestamp, action, ip);

    fclose(file);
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
void notify_stm32(const char *alert_type, const char *src_ip)
{
    char event;

    if (strcmp(alert_type, "Possible ICMP Flood") == 0)
    {
        event = '3';
    }
    else if (strcmp(alert_type, "Possible Port Scan") == 0)
    {
        event = '4';
    }
else if (strcmp(alert_type, "Modbus Policy Violation") == 0)
{
    event = '5';
}
    else if (
        strcmp(alert_type, "Suspicious SYN+FIN") == 0 ||
        strcmp(alert_type, "Suspicious SYN+RST") == 0 ||
        strcmp(alert_type, "NULL TCP Flags") == 0 ||
        strcmp(alert_type, "Possible Xmas Scan") == 0)
    {
        event = '2';
    }
    else
    {
        return;
    }

    int fd = serial_open("/dev/ttyACM0");

    if (fd < 0)
    {
        printf("[UART] STM32 connection failed\n");
        return;
    }

    if (serial_send_security_event(fd, event, src_ip) == 0)
    {
        printf("[UART] Event %c sent to STM32\n", event);
    }
    else
    {
        printf("[UART] Event transmission failed\n");
    }

    serial_close(fd);
}
void inspect_modbus(const uint8_t *payload,
                    unsigned int payload_len,
                    unsigned int src_port,
                    unsigned int dst_port,
                    const char *src_ip)
{
    if (src_port != 1502 && dst_port != 1502)
        return;

    if (payload_len < 8)
        return;

    uint16_t protocol_id =
        ((uint16_t)payload[2] << 8) | payload[3];

    uint16_t length =
        ((uint16_t)payload[4] << 8) | payload[5];

    if (protocol_id != 0 ||
        length < 2 ||
        length > 254 ||
        payload_len != (unsigned int)length + 6)
        return;

    int is_request = (dst_port == 1502);

    printf("\n[MODBUS] Industrial Traffic Detected\n");

    parse_modbus(payload, payload_len, is_request);

    if (is_request)
    {
        uint8_t function_code = payload[7];

        if (check_modbus_security(function_code))
        {
            log_alert("Modbus Policy Violation", src_ip);

            block_ip(src_ip);
        }
    }
}
