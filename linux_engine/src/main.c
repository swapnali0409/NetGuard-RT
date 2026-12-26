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

#include "notification.h"
void detect_tcp_attack(unsigned char flags,const char *src_ip);
void detect_icmp_flood(unsigned char type,const char *src_ip);
void detect_port_scan(const char *src_ip, unsigned int dst_port);
void log_alert(const char *alert_type, const char *src_ip);
void block_ip(const char *ip);

void log_prevention(const char *action, const char *ip);
void remove_expired_ips(void);



void *expiration_thread(void *arg);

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

        ips_stop_expiration();
        pthread_join(expiration, NULL);

        return 1;
    }

    if (pthread_create(&capture, NULL,
                       capture_thread, NULL) != 0)
    {
        fprintf(stderr, "Capture thread creation failed\n");

        capture_signal_done();

        pthread_join(analysis, NULL);

        ips_stop_expiration();
        pthread_join(expiration, NULL);

        return 1;
    }


    if (notification_start() != 0)
        fprintf(stderr, "Heartbeat thread creation failed\n");

    pthread_join(capture, NULL);

    pthread_join(analysis, NULL);

    ips_stop_expiration();

    pthread_join(expiration, NULL);

    ips_cleanup();

    capture_cleanup();

    notification_stop();

    if (capture_failed())
    {
        printf("\nPacket capture failed\n");
        return 1;
    }

    printf("\nPacket processing completed\n");

    return 0;
}



