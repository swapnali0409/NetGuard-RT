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
#define QUEUE_SIZE 10
#define MAX_PACKET_SIZE 65535
#define TOTAL_PACKETS 100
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

typedef struct
{
    unsigned int length;
    unsigned char data[MAX_PACKET_SIZE];

} Packet;

Packet queue[QUEUE_SIZE];

int front = 0;
int rear = 0;
int count = 0;
int capture_done = 0;
int capture_error = 0;

const char *filter_expression = "ip";

pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

pthread_cond_t not_empty = PTHREAD_COND_INITIALIZER;
pthread_cond_t not_full = PTHREAD_COND_INITIALIZER;

/* Packet capture callback */

void packet_handler(
    unsigned char *args,
    const struct pcap_pkthdr *header,
    const unsigned char *packet)
{
    (void)args;

    if(header->caplen > MAX_PACKET_SIZE)
        return;

    pthread_mutex_lock(&lock);

    while(count == QUEUE_SIZE)
    {
        pthread_cond_wait(&not_full, &lock);
    }

    queue[rear].length = header->caplen;

    memcpy(queue[rear].data,
           packet,
           header->caplen);

    rear = (rear + 1) % QUEUE_SIZE;

    count++;

    printf("Capture: Packet stored | Count: %d\n",
           count);

    pthread_cond_signal(&not_empty);

    pthread_mutex_unlock(&lock);
}

/* Capture thread */

void *capture_thread(void *arg)
{
    (void)arg;

    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t *handle = pcap_open_live(
        "lo", MAX_PACKET_SIZE, 0, 1000, errbuf);

    if(handle == NULL)
    {
        printf("Capture error: %s\n", errbuf);
        capture_error = 1;
    }
    else
    {
        if(pcap_datalink(handle) == DLT_EN10MB)
        {
            struct bpf_program filter;

            if(pcap_compile(handle, &filter,
                            filter_expression, 1,
                            PCAP_NETMASK_UNKNOWN) == -1)
            {
                printf("Filter compilation failed: %s\n",
                       pcap_geterr(handle));

                capture_error = 1;
            }
            else
            {
                if(pcap_setfilter(handle, &filter) == -1)
                {
                    printf("Filter installation failed: %s\n",
                           pcap_geterr(handle));

                    capture_error = 1;
                }
                else
                {
                    printf("BPF filter applied successfully\n");

                    printf("Filter: %s\n",
                           filter_expression);

                    printf("Capture thread started\n");

                    if(pcap_loop(handle, TOTAL_PACKETS,
                                 packet_handler, NULL) == -1)
                    {
                        printf("Capture error: %s\n",
                               pcap_geterr(handle));

                        capture_error = 1;
                    }
                }

                pcap_freecode(&filter);
            }
        }
        else
        {
            printf("Unsupported data link type\n");
            capture_error = 1;
        }

        pcap_close(handle);
    }

    pthread_mutex_lock(&lock);

    capture_done = 1;

    pthread_cond_broadcast(&not_empty);

    pthread_mutex_unlock(&lock);

    return NULL;
}

/* Detailed protocol parser */

void analyze_packet(Packet *packet)
{
    unsigned char *data = packet->data;

    if(packet->length < 34)
        return;

    unsigned int ethertype =
        (data[12] << 8) | data[13];

    if(ethertype != 0x0800)
        return;

    unsigned char *ip = data + 14;

    unsigned int version = ip[0] >> 4;

    unsigned int ihl = (ip[0] & 0x0F) * 4;

    if(version != 4 || ihl < 20 ||
       packet->length < 14 + ihl)
        return;

    unsigned int total_length =
        (ip[2] << 8) | ip[3];

    if(total_length < ihl ||
       packet->length < 14 + total_length)
        return;

    unsigned int ttl = ip[8];

    unsigned int protocol = ip[9];

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];

    if(inet_ntop(AF_INET, ip + 12,
                 src_ip, sizeof(src_ip)) == NULL)
        return;

    if(inet_ntop(AF_INET, ip + 16,
                 dst_ip, sizeof(dst_ip)) == NULL)
        return;

    printf("\n========== PACKET ==========\n");

    printf("Packet Length : %u bytes\n",
           packet->length);

    printf("Source IP     : %s\n", src_ip);

    printf("Destination IP: %s\n", dst_ip);

    printf("TTL           : %u\n", ttl);

    printf("IP Length     : %u bytes\n",
           total_length);

    unsigned int fragment =
        (ip[6] << 8) | ip[7];

    if(fragment & 0x3FFF)
    {
        printf("Fragmented IPv4 packet\n");
        printf("============================\n");
        return;
    }

    unsigned char *transport = ip + ihl;

    unsigned int transport_length =
        total_length - ihl;

    /* TCP parsing */

    if(protocol == 6)
    {
        if(transport_length < 20)
            return;

        unsigned int src_port =
            (transport[0] << 8) | transport[1];

        unsigned int dst_port =
            (transport[2] << 8) | transport[3];

        unsigned int tcp_header =
            (transport[12] >> 4) * 4;

        if(tcp_header < 20 ||
           tcp_header > transport_length)
            return;

        unsigned char flags = transport[13];
       detect_tcp_attack(flags,src_ip);
if((flags & 0x12)==0x02)
{
detect_port_scan(src_ip, dst_port);
}

        printf("Protocol      : TCP\n");

        printf("Source Port   : %u\n", src_port);

        printf("Dest Port     : %u\n", dst_port);

        printf("TCP Flags     : ");

        if(flags & 0x01) printf("FIN ");
        if(flags & 0x02) printf("SYN ");
        if(flags & 0x04) printf("RST ");
        if(flags & 0x08) printf("PSH ");
        if(flags & 0x10) printf("ACK ");
        if(flags & 0x20) printf("URG ");
        if(flags & 0x40) printf("ECE ");
        if(flags & 0x80) printf("CWR ");

        printf("\n");

        printf("Payload Length: %u bytes\n",
               transport_length - tcp_header);
inspect_modbus(
    transport + tcp_header,
    transport_length - tcp_header,
    src_port,
    dst_port,
    src_ip
);
    }

    /* UDP parsing */

    else if(protocol == 17)
    {
        if(transport_length < 8)
            return;

        unsigned int src_port =
            (transport[0] << 8) | transport[1];

        unsigned int dst_port =
            (transport[2] << 8) | transport[3];

        unsigned int udp_length =
            (transport[4] << 8) | transport[5];

        if(udp_length < 8 ||
           udp_length > transport_length)
            return;

        printf("Protocol      : UDP\n");

        printf("Source Port   : %u\n", src_port);

        printf("Dest Port     : %u\n", dst_port);

        printf("UDP Length    : %u bytes\n",
               udp_length);

        printf("Payload Length: %u bytes\n",
               udp_length - 8);
    }

    /* ICMP parsing */

    else if(protocol == 1)
    {
        if(transport_length < 8)
            return;
unsigned char type = transport[0];
/*unsigned char code = transport[1];*/
detect_icmp_flood(type,src_ip);
        printf("Protocol      : ICMP\n");

        printf("ICMP Type     : %u\n",
               transport[0]);

        printf("ICMP Code     : %u\n",
               transport[1]);

        if(transport[0] == 8)
        {
            printf("Message       : Echo Request\n");

            printf("Data Length   : %u bytes\n",
                   transport_length - 8);
        }
        else if(transport[0] == 0)
        {
            printf("Message       : Echo Reply\n");

            printf("Data Length   : %u bytes\n",
                   transport_length - 8);
        }
    }

    /* Other protocols */

    else
    {
        printf("Protocol      : Other (%u)\n",
               protocol);
    }

    printf("============================\n");
}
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

/* Analysis thread */

void *analysis_thread(void *arg)
{
    (void)arg;

    Packet packet;

    while(1)
    {
        pthread_mutex_lock(&lock);

        while(count == 0 && !capture_done)
        {
            pthread_cond_wait(&not_empty, &lock);
        }

        if(count == 0 && capture_done)
        {
            pthread_mutex_unlock(&lock);
            break;
        }

        packet = queue[front];

        front = (front + 1) % QUEUE_SIZE;

        count--;

        pthread_cond_signal(&not_full);

        pthread_mutex_unlock(&lock);

        analyze_packet(&packet);
    }

    return NULL;
}

/* Main function */

int main(int argc, char *argv[])
{
    if (argc > 1)
    {
        filter_expression = argv[1];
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

        pthread_mutex_lock(&lock);
        capture_done = 1;
        pthread_cond_broadcast(&not_empty);
        pthread_mutex_unlock(&lock);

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

    pthread_mutex_destroy(&lock);

    pthread_cond_destroy(&not_empty);

    pthread_cond_destroy(&not_full);

    if (capture_error)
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
