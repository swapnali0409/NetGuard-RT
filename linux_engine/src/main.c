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

void notify_stm32(const char *alert_type, const char *src_ip);
void detect_tcp_attack(unsigned char flags,const char *src_ip);
void detect_icmp_flood(unsigned char type,const char *src_ip);
void detect_port_scan(const char *src_ip, unsigned int dst_port);
void log_alert(const char *alert_type, const char *src_ip);
void block_ip(const char *ip);
void inspect_modbus(const uint8_t *payload, unsigned int payload_len, unsigned int src_port, unsigned int dst_port, const char *src_ip);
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

    pthread_join(capture, NULL);

    pthread_join(analysis, NULL);

    ips_stop_expiration();

    pthread_join(expiration, NULL);

    ips_cleanup();

    capture_cleanup();

    if (capture_failed())
    {
        printf("\nPacket capture failed\n");
        return 1;
    }

    printf("\nPacket processing completed\n");

    return 0;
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
