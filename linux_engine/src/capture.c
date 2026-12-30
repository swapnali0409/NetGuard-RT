#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>
#include <string.h>
#include <pthread.h>
#include <pcap.h>
#include "capture.h"
#include "live_metrics.h"
#include "parser.h"


static Packet queue[QUEUE_SIZE];

static int front = 0;
static int rear = 0;
static int count = 0;
static int queue_limit = QUEUE_SIZE;

static int read_setting(const char *name,
                        int fallback, int minimum, int maximum)
{
    const char *value = getenv(name);

    if (value == NULL)
        return fallback;

    char *end;
    errno = 0;

    long result = strtol(value, &end, 10);

    if (errno != 0 || end == value || *end != '\0' ||
        result < minimum || result > maximum)
    {
        fprintf(stderr,
                "Invalid %s; using default %d\n",
                name, fallback);
        return fallback;
    }

    return (int)result;
}

static int capture_done = 0;
static int stop_requested = 0;
static pcap_t *active_handle = NULL;
static uint64_t shutdown_discarded = 0;
static int capture_error = 0;

static uint64_t received_packets = 0;
static uint64_t processed_packets = 0;
static uint64_t oversized_packets = 0;
static uint64_t queue_full_events = 0;
static unsigned int queue_peak = 0;

static uint64_t first_packet_ns = 0;
static uint64_t last_processed_ns = 0;
static uint64_t total_analysis_ns = 0;
static uint64_t max_analysis_ns = 0;

static struct pcap_stat capture_stats;
static int stats_available = 0;

static uint64_t monotonic_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);

    return (uint64_t)ts.tv_sec * 1000000000ULL
           + (uint64_t)ts.tv_nsec;
}

static void report_performance(void)
{
    double duration = 0.0;
    double throughput = 0.0;
    double average_us = 0.0;

    if (first_packet_ns &&
        last_processed_ns > first_packet_ns)
    {
        duration =
            (last_processed_ns - first_packet_ns) / 1e9;

        throughput = processed_packets / duration;
    }

    if (processed_packets)
    {
        average_us =
            (double)total_analysis_ns /
            processed_packets / 1000.0;
    }

    printf("\n===== PERFORMANCE SUMMARY =====\n");
    printf("Packets received : %" PRIu64 "\n",
           received_packets);
    printf("Packets processed: %" PRIu64 "\n",
           processed_packets);
    printf("Oversized packets: %" PRIu64 "\n",
           oversized_packets);
    printf("Shutdown discarded: %" PRIu64 "\n",
           shutdown_discarded);
    printf("Queue peak       : %u/%d\n",
           queue_peak, queue_limit);
    printf("Queue full waits : %" PRIu64 "\n",
           queue_full_events);
    printf("Duration         : %.6f seconds\n", duration);
    printf("Throughput       : %.2f packets/sec\n",
           throughput);
    printf("Average analysis : %.2f us\n", average_us);
    printf("Maximum analysis : %.2f us\n",
           max_analysis_ns / 1000.0);

    if (stats_available)
    {
        printf("PCAP received    : %u\n",
               capture_stats.ps_recv);
        printf("PCAP drops       : %u\n",
               capture_stats.ps_drop);
    }
    else
    {
        printf("PCAP statistics  : unavailable\n");
    }

    printf("===============================\n");
}

static const char *filter_expression = DEFAULT_FILTER;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static pthread_cond_t not_empty = PTHREAD_COND_INITIALIZER;
static pthread_cond_t not_full = PTHREAD_COND_INITIALIZER;


/* Copy metrics while holding the queue lock; filesystem I/O runs outside it. */
static void collect_live_metrics(struct live_metrics_snapshot *s)
{
    pthread_mutex_lock(&lock);
    s->received = received_packets;
    s->processed = processed_packets;
    s->full_waits = queue_full_events;
    s->analysis_ns = total_analysis_ns;
    s->max_analysis_ns = max_analysis_ns;
    s->depth = (unsigned int)count;
    s->capacity = (unsigned int)queue_limit;
    s->peak = queue_peak;
    s->capture_done = capture_done;
    pthread_mutex_unlock(&lock);
}

/* Packet capture callback */

void packet_handler(
    unsigned char *args,
    const struct pcap_pkthdr *header,
    const unsigned char *packet)
{
    (void)args;

    pthread_mutex_lock(&lock);

    received_packets++;

    if (!first_packet_ns)
        first_packet_ns = monotonic_ns();

    if(header->caplen > MAX_PACKET_SIZE)
    {
        oversized_packets++;
        pthread_mutex_unlock(&lock);
        return;
    }

    if (count == queue_limit)
        queue_full_events++;

    while(count == queue_limit && !stop_requested)
    {
        pthread_cond_wait(&not_full, &lock);
    }

    if (stop_requested)
    {
        shutdown_discarded++;
        pthread_mutex_unlock(&lock);
        return;
    }

    queue[rear].length = header->caplen;

    memcpy(queue[rear].data,
           packet,
           header->caplen);

    rear = (rear + 1) % queue_limit;

    count++;

    if ((unsigned int)count > queue_peak)
        queue_peak = (unsigned int)count;

    printf("Capture: Packet stored | Count: %d\n",
           count);

    pthread_cond_signal(&not_empty);

    pthread_mutex_unlock(&lock);
}

/* Capture thread */

void *capture_thread(void *arg)
{
    (void)arg;

    int capture_limit = read_setting(
        "NETGUARD_CAPTURE_COUNT", TOTAL_PACKETS, 0, 1000000);

    pthread_mutex_lock(&lock);

    queue_limit = read_setting(
        "NETGUARD_QUEUE_LIMIT", QUEUE_SIZE, 1, QUEUE_SIZE);

    pthread_mutex_unlock(&lock);

    if (capture_limit == 0)
        printf("Capture mode: continuous\n");
    else
        printf("Capture limit: %d packets\n", capture_limit);
    printf("Queue capacity: %d packets\n", queue_limit);

    int capture_timeout = read_setting(
        "NETGUARD_CAPTURE_TIMEOUT_MS",
        CAPTURE_TIMEOUT_MS, 1, 10000);

    printf("Capture timeout: %d ms\n", capture_timeout);

    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t *handle = pcap_open_live(
        CAPTURE_INTERFACE, MAX_PACKET_SIZE, 0, capture_timeout, errbuf);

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

                    if (live_metrics_start(collect_live_metrics) != 0)
                        fprintf(stderr, "[METRICS] Publisher unavailable\n");

                    pthread_mutex_lock(&lock);
                    active_handle = handle;
                    int should_capture = !stop_requested;
                    pthread_mutex_unlock(&lock);

                    if(should_capture &&
                       pcap_loop(handle, capture_limit == 0 ? -1 : capture_limit,
                                 packet_handler, NULL) == PCAP_ERROR)
                    {
                        printf("Capture error: %s\n",
                               pcap_geterr(handle));

                        capture_error = 1;
                    }
                }

                pthread_mutex_lock(&lock);
                active_handle = NULL;
                pthread_mutex_unlock(&lock);

                pcap_freecode(&filter);
            }
        }
        else
        {
            printf("Unsupported data link type\n");
            capture_error = 1;
        }

        if (!capture_error &&
            pcap_stats(handle, &capture_stats) == 0)
        {
            stats_available = 1;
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

        front = (front + 1) % queue_limit;

        count--;

        pthread_cond_signal(&not_full);

        pthread_mutex_unlock(&lock);

        uint64_t start = monotonic_ns();

        analyze_packet(&packet);

        uint64_t end = monotonic_ns();
        uint64_t elapsed = end - start;

        pthread_mutex_lock(&lock);

        processed_packets++;
        total_analysis_ns += elapsed;
        last_processed_ns = end;

        if (elapsed > max_analysis_ns)
            max_analysis_ns = elapsed;

        pthread_mutex_unlock(&lock);
    }

    return NULL;
}


void capture_set_filter(const char *expression)
{
    filter_expression = expression;
}

void capture_request_stop(void)
{
    pthread_mutex_lock(&lock);

    stop_requested = 1;

    if (active_handle != NULL)
        pcap_breakloop(active_handle);

    pthread_cond_broadcast(&not_full);

    pthread_mutex_unlock(&lock);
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
    live_metrics_stop();
    report_performance();

    pthread_mutex_destroy(&lock);
    pthread_cond_destroy(&not_empty);
    pthread_cond_destroy(&not_full);
}

int capture_failed(void)
{
    return capture_error;
}
