#ifndef NETGUARD_LIVE_METRICS_H
#define NETGUARD_LIVE_METRICS_H

#include <stdint.h>

struct live_metrics_snapshot {
    uint64_t received;
    uint64_t processed;
    uint64_t full_waits;
    uint64_t analysis_ns;
    uint64_t max_analysis_ns;
    unsigned int depth;
    unsigned int capacity;
    unsigned int peak;
    int capture_done;
};

/* Callback obtains a consistent snapshot under the capture queue mutex. */
typedef void (*live_metrics_reader)(struct live_metrics_snapshot *);

int live_metrics_start(live_metrics_reader reader);
void live_metrics_stop(void);

#endif
