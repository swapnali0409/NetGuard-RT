#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <pcap.h>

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
const char *filter_expression = "ip";

pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

pthread_cond_t not_empty = PTHREAD_COND_INITIALIZER;
pthread_cond_t not_full = PTHREAD_COND_INITIALIZER;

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

void *capture_thread(void *arg)
{
    (void)arg;

    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t *handle = pcap_open_live(
        "lo", MAX_PACKET_SIZE, 0, 1000, errbuf);

    if(handle == NULL)
    {
        printf("Capture error: %s\n", errbuf);
    }
    else
    {
        if(pcap_datalink(handle) == DLT_EN10MB)
        {
            // BPF packet filter
            struct bpf_program filter;

            if(pcap_compile(handle, &filter,
                            filter_expression, 1,
                            PCAP_NETMASK_UNKNOWN) == -1)
            {
                printf("Filter compilation failed: %s\n",
                       filter_expression);
            }
            else
            {
                if(pcap_setfilter(handle, &filter) == -1)
                {
                    printf("Filter installation failed: %s\n",
                           pcap_geterr(handle));
                }
                else
                {
                    printf("BPF filter applied successfully\n");
                    printf("Filter: filter_expression\n");
                    printf("Capture thread started\n");

                    if(pcap_loop(handle, TOTAL_PACKETS,
                                 packet_handler, NULL) == -1)
                    {
                        printf("Error: %s\n",
                               pcap_geterr(handle));
                    }
                }

                pcap_freecode(&filter);
            }
        }
        else
        {
            printf("Unsupported data link type\n");
        }

        pcap_close(handle);
    }

    pthread_mutex_lock(&lock);

    capture_done = 1;

    pthread_cond_broadcast(&not_empty);

    pthread_mutex_unlock(&lock);

    return NULL;
}

void analyze_packet(Packet *packet)
{
    printf("\nAnalysis: Packet length = %u bytes\n",
           packet->length);

    if(packet->length < 14)
        return;

    unsigned int ethertype =
        (packet->data[12] << 8) |
         packet->data[13];

    if(ethertype == 0x0800)
    {
        if(packet->length < 34)
            return;

        unsigned int version =
            packet->data[14] >> 4;

        unsigned int ihl =
            (packet->data[14] & 0x0F) * 4;

        if(version != 4 || ihl < 20 ||
           packet->length < 14 + ihl)
            return;

        printf("Ethernet Type: IPv4\n");

        unsigned char protocol =
            packet->data[23];

        switch(protocol)
        {
            case 1:
                printf("Protocol: ICMP\n");
                break;

            case 6:
                printf("Protocol: TCP\n");
                break;

            case 17:
                printf("Protocol: UDP\n");
                break;

            default:
                printf("Protocol: Other\n");
        }
    }
    else
    {
        printf("Non-IPv4 packet\n");
    }
}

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

int main(int argc, char *argv[])
{
    if(argc > 1)
    {
        filter_expression = argv[1];
    }

    pthread_t capture;
    pthread_t analysis;

    pthread_create(&capture, NULL,
                   capture_thread, NULL);

    pthread_create(&analysis, NULL,
                   analysis_thread, NULL);

    pthread_join(capture, NULL);
    pthread_join(analysis, NULL);

    pthread_mutex_destroy(&lock);

    pthread_cond_destroy(&not_empty);
    pthread_cond_destroy(&not_full);

    printf("\nPacket processing completed\n");

    return 0;
}
