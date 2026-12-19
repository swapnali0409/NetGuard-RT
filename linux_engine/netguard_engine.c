#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <pcap.h>
#include <arpa/inet.h>

#define QUEUE_SIZE 10
#define MAX_PACKET_SIZE 65535
#define TOTAL_PACKETS 8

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
    if(argc > 1)
    {
        filter_expression = argv[1];
    }

    pthread_t capture;
    pthread_t analysis;

    printf("===== NetGuard-RT Engine =====\n");

    if(pthread_create(&analysis, NULL,
                      analysis_thread, NULL) != 0)
    {
        fprintf(stderr, "Analysis thread creation failed\n");
        return 1;
    }

    if(pthread_create(&capture, NULL,
                      capture_thread, NULL) != 0)
    {
        fprintf(stderr, "Capture thread creation failed\n");

        pthread_mutex_lock(&lock);
        capture_done = 1;
        pthread_cond_broadcast(&not_empty);
        pthread_mutex_unlock(&lock);

        pthread_join(analysis, NULL);

        return 1;
    }

    pthread_join(capture, NULL);

    pthread_join(analysis, NULL);

    pthread_mutex_destroy(&lock);

    pthread_cond_destroy(&not_empty);

    pthread_cond_destroy(&not_full);

    if(capture_error)
    {
        printf("\nPacket capture failed\n");
        return 1;
    }

    printf("\nPacket processing completed\n");

    return 0;
}
