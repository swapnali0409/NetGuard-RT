#include "live_metrics.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static pthread_t worker;
static atomic_bool running;
static bool started;
static const char *output_path;
static char boot_id[64];
static live_metrics_reader read_snapshot;

struct sample_previous {
    uint64_t time_ns;
    uint64_t processed;
    double cpu_s;
    bool cpu_valid;
};

static uint64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static bool read_cpu(double *cpu)
{
    struct rusage r;
    if (getrusage(RUSAGE_SELF, &r) != 0)
        return false;
    *cpu = r.ru_utime.tv_sec + r.ru_stime.tv_sec +
           (r.ru_utime.tv_usec + r.ru_stime.tv_usec) / 1000000.0;
    return true;
}

static long long read_rss_kib(void)
{
    FILE *f = fopen("/proc/self/statm", "r");
    unsigned long total, resident;
    long page_size = sysconf(_SC_PAGESIZE);
    if (f == NULL)
        return -1;
    int n = fscanf(f, "%lu %lu", &total, &resident);
    fclose(f);
    if (n != 2 || page_size <= 0)
        return -1;
    return (long long)resident * page_size / 1024;
}

static int publish(struct sample_previous *prev, bool stopped)
{
    struct live_metrics_snapshot s = {0};
    read_snapshot(&s);

    uint64_t now = now_ns();
    double cpu_s = 0.0;
    bool cpu_valid = read_cpu(&cpu_s);
    if (now == 0)
        return -1;

    char cpu[48] = "null";
    char rate[48] = "null";
    if (!stopped && prev->time_ns && now > prev->time_ns) {
        double seconds = (now - prev->time_ns) / 1e9;
        if (cpu_valid && prev->cpu_valid && cpu_s >= prev->cpu_s)
            snprintf(cpu, sizeof(cpu), "%.2f",
                     100.0 * (cpu_s - prev->cpu_s) / seconds);
        if (s.processed >= prev->processed)
            snprintf(rate, sizeof(rate), "%.2f",
                     (s.processed - prev->processed) / seconds);
    }
    prev->time_ns = now;
    prev->processed = s.processed;
    prev->cpu_s = cpu_s;
    prev->cpu_valid = cpu_valid;

    double average = s.processed ?
        (double)s.analysis_ns / s.processed / 1000.0 : 0.0;

    char temporary[PATH_MAX];
    int length = snprintf(temporary, sizeof(temporary),
                          "%s.XXXXXX", output_path);
    if (length < 0 || (size_t)length >= sizeof(temporary))
        return -1;

    int fd = mkstemp(temporary);
    if (fd < 0)
        return -1;
    /* Metrics contain counters only; Flask runs as an unprivileged user. */
    if (fchmod(fd, 0644) != 0) {
        close(fd);
        unlink(temporary);
        return -1;
    }
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(temporary);
        return -1;
    }

    int written = fprintf(f,
        "{\"boot_id\":\"%s\",\"pid\":%ld,"
        "\"sample_ns\":%" PRIu64 ",\"state\":\"%s\","
        "\"received\":%" PRIu64 ",\"processed\":%" PRIu64 ","
        "\"queue_full_waits\":%" PRIu64 ",\"queue_depth\":%u,"
        "\"queue_capacity\":%u,\"queue_peak\":%u,"
        "\"average_analysis_us\":%.2f,\"maximum_analysis_us\":%.2f,"
        "\"processed_per_second\":%s,\"cpu_percent\":%s,"
        "\"rss_kib\":%lld}\n",
        boot_id, (long)getpid(), now,
        stopped ? "stopped" : (s.capture_done ? "draining" : "capturing"),
        s.received, s.processed, s.full_waits, s.depth, s.capacity, s.peak,
        average, s.max_analysis_ns / 1000.0, rate, cpu, read_rss_kib());

    int close_status = fclose(f);
    if (written < 0 || close_status != 0 ||
        rename(temporary, output_path) != 0) {
        unlink(temporary);
        return -1;
    }
    return 0;
}

static void *publisher(void *unused)
{
    (void)unused;
    struct sample_previous prev = {0};
    bool warned = false;

    while (atomic_load(&running)) {
        if (publish(&prev, false) != 0) {
            if (!warned)
                fprintf(stderr, "[METRICS] Snapshot publication failed\n");
            warned = true;
        } else {
            warned = false;
        }
        struct timespec delay = {1, 0};
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR &&
               atomic_load(&running)) {}
    }

    if (publish(&prev, true) != 0)
        fprintf(stderr, "[METRICS] Final snapshot publication failed\n");
    return NULL;
}

int live_metrics_start(live_metrics_reader reader)
{
    output_path = getenv("NETGUARD_LIVE_METRICS");
    if (output_path == NULL || *output_path == '\0')
        return 0;

    if (output_path[0] != '/') {
        fprintf(stderr, "[METRICS] Use an absolute snapshot path\n");
        return -1;
    }

    FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (f == NULL)
        return -1;
    int n = fscanf(f, "%63s", boot_id);
    fclose(f);
    if (n != 1)
        return -1;

    read_snapshot = reader;
    atomic_store(&running, true);
    int error = pthread_create(&worker, NULL, publisher, NULL);
    if (error != 0) {
        atomic_store(&running, false);
        fprintf(stderr, "[METRICS] Thread start failed: %s\n",
                strerror(error));
        return -1;
    }

    started = true;
    printf("[METRICS] Live snapshot publisher started\n");
    return 0;
}

void live_metrics_stop(void)
{
    if (!started)
        return;
    atomic_store(&running, false);
    pthread_join(worker, NULL);
    started = false;
}
