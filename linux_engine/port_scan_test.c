#include <stdio.h>
#include <string.h>
#include <time.h>

#define MAX_PORTS 100
#define PORT_THRESHOLD 5
#define TIME_WINDOW 5

typedef struct
{
    char src_ip[16];
    unsigned int ports[MAX_PORTS];
    unsigned int count;
    time_t start_time;

} PortTracker;

PortTracker tracker = {0};

void detect_port_scan(const char *src_ip,
                      unsigned int dst_port,
                      time_t current_time)
{
    // Reset for a new source or time window
    if (strcmp(tracker.src_ip, src_ip) != 0 ||
        current_time - tracker.start_time >= TIME_WINDOW)
    {
        snprintf(tracker.src_ip,
                 sizeof(tracker.src_ip), "%s", src_ip);

        tracker.count = 0;
        tracker.start_time = current_time;
    }

    // Check whether port is already recorded
    for (unsigned int i = 0; i < tracker.count; i++)
    {
        if (tracker.ports[i] == dst_port)
        {
            printf("Repeated port: %u\n", dst_port);
            return;
        }
    }

    // Store new destination port
    if (tracker.count < MAX_PORTS)
    {
        tracker.ports[tracker.count] = dst_port;
        tracker.count++;
    }

    printf("Source IP: %s | Port: %u | Count: %u\n",
           src_ip, dst_port, tracker.count);

    // Generate security alert
    if (tracker.count == PORT_THRESHOLD + 1)
    {
        printf("[ALERT] Possible Port Scan Detected!\n");
        printf("Suspicious Source IP: %s\n", src_ip);
    }
}

int main(void)
{
    time_t now = time(NULL);

    printf("===== NORMAL TRAFFIC TEST =====\n");

    detect_port_scan("192.168.1.10", 80, now);
    detect_port_scan("192.168.1.10", 80, now);
    detect_port_scan("192.168.1.10", 80, now);

    printf("\n===== SUSPICIOUS TRAFFIC TEST =====\n");

    detect_port_scan("192.168.1.20", 22, now);
    detect_port_scan("192.168.1.20", 80, now);
    detect_port_scan("192.168.1.20", 443, now);
    detect_port_scan("192.168.1.20", 502, now);
    detect_port_scan("192.168.1.20", 1883, now);
    detect_port_scan("192.168.1.20", 8080, now);

    return 0;
}
