#ifndef CONFIG_H
#define CONFIG_H

/* Packet capture configuration */
#define CAPTURE_INTERFACE "lo"
#define DEFAULT_FILTER "ip"
#define CAPTURE_TIMEOUT_MS 1000
#define QUEUE_SIZE 10
#define MAX_PACKET_SIZE 65535
#define TOTAL_PACKETS 100

/* IDS configuration */
#define MAX_SOURCES 32
#define MAX_PORTS 100
#define PORT_THRESHOLD 5
#define TIME_WINDOW 5
#define MAX_ICMP_SOURCES 32
#define ICMP_THRESHOLD 10

/* IPS configuration */
#define MAX_BLOCKED_IPS 10
#define BLOCK_DURATION 10

/* Industrial communication */
#define MODBUS_TCP_PORT 1502
#define STM32_SERIAL_DEVICE "/dev/ttyACM0"

/* Logging configuration */
#define SECURITY_ALERT_LOG "security_alerts.log"
#define PREVENTION_EVENT_LOG "prevention_events.log"


/* Modbus rate monitoring */
#define MODBUS_RATE_LIMIT 10
#define MODBUS_RATE_WINDOW_MS 1000
#define MAX_MODBUS_SOURCES 32
#endif
