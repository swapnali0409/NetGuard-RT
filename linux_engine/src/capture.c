#include "config.h"

#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <pcap.h>
#include "capture.h"
#include "parser.h"


static Packet queue[QUEUE_SIZE];

static int front = 0;
static int rear = 0;
static int count = 0;
static int capture_done = 0;
static int capture_error = 0;

static const char *filter_expression = DEFAULT_FILTER;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static pthread_cond_t not_empty = PTHREAD_COND_INITIALIZER;
static pthread_cond_t not_full = PTHREAD_COND_INITIALIZER;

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
        CAPTURE_INTERFACE, MAX_PACKET_SIZE, 0, CAPTURE_TIMEOUT_MS, errbuf);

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

        packet.length = queue[front].length;
        memcpy(packet.data, queue[front].data,packet.length);

        front = (front + 1) % QUEUE_SIZE;

        count--;

        pthread_cond_signal(&not_full);

        pthread_mutex_unlock(&lock);

        analyze_packet(&packet);
    }

    return NULL;
}


void capture_set_filter(const char *expression)
{
    filter_expression = expression;
}

void capture_signal_done(void)
{
    pthread_mutex_lock(&lock);
    capture_done = 1;
    pthread_cond_broadcast(&not_empty);
    pthread_mutex_unlock(&lock);
}

void capture_cleanup(void)
{
    pthread_mutex_destroy(&lock);
    pthread_cond_destroy(&not_empty);
    pthread_cond_destroy(&not_full);
}

int capture_failed(void)
{
    return capture_error;
}
