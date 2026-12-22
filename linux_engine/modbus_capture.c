#include <stdio.h>
#include <stdint.h>
#include <pcap.h>
#include "modbus.h"
#include "modbus_security.h"

#define MODBUS_PORT 1502
#define ETHERNET_SIZE 14

static uint16_t get_u16(const uint8_t *data)
{
    return ((uint16_t)data[0] << 8) | data[1];
}

void packet_handler(u_char *args,
                    const struct pcap_pkthdr *header,
                    const u_char *packet)
{
    (void)args;

    if (header->caplen < ETHERNET_SIZE + 20)
        return;

    // Check IPv4 EtherType
    if (get_u16(packet + 12) != 0x0800)
        return;

    const uint8_t *ip = packet + ETHERNET_SIZE;

    unsigned int ip_header_len = (ip[0] & 0x0F) * 4;
    unsigned int ip_total_len = get_u16(ip + 2);

    // Validate IPv4 and TCP
    if ((ip[0] >> 4) != 4 ||
        ip_header_len < 20 ||
        ip[9] != 6)
        return;

    // Skip fragmented IPv4 packets
    if (get_u16(ip + 6) & 0x3FFF)
        return;

    if (ip_total_len < ip_header_len + 20 ||
        header->caplen < ETHERNET_SIZE + ip_total_len)
        return;

    const uint8_t *tcp = ip + ip_header_len;

    uint16_t src_port = get_u16(tcp);
    uint16_t dst_port = get_u16(tcp + 2);

    unsigned int tcp_header_len = (tcp[12] >> 4) * 4;

    if (tcp_header_len < 20 ||
        ip_total_len < ip_header_len + tcp_header_len)
        return;

    unsigned int payload_len =
        ip_total_len - ip_header_len - tcp_header_len;

    if (payload_len == 0)
        return;

    const uint8_t *payload = tcp + tcp_header_len;

    if (src_port != MODBUS_PORT &&
        dst_port != MODBUS_PORT)
        return;

    printf("\n============================\n");
    printf("Modbus TCP Traffic Detected\n");
    printf("Source Port: %u\n", src_port);
    printf("Destination Port: %u\n", dst_port);
    printf("Payload Length: %u bytes\n", payload_len);

    int is_request = (dst_port == MODBUS_PORT);

    printf("Direction: %s\n",
           is_request ? "SCADA -> PLC" : "PLC -> SCADA");

    parse_modbus(payload, payload_len, is_request);
// Check security policy for complete Modbus requests
if (is_request && payload_len >= 8)
{
    uint16_t protocol_id = get_u16(payload + 2);
    uint16_t length = get_u16(payload + 4);

    if (protocol_id == 0 &&
        length >= 2 &&
        length <= 254 &&
        payload_len == (unsigned int)length + 6)
    {
        uint8_t function_code = payload[7];

        check_modbus_security(function_code);
    }
}
}

int main(void)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program filter;

    pcap_t *handle = pcap_open_live(
        "lo", 65535, 0, 1000, errbuf
    );

    if (handle == NULL)
    {
        fprintf(stderr, "%s\n", errbuf);
        return 1;
    }

    if (pcap_datalink(handle) != DLT_EN10MB)
    {
        printf("Unsupported link type\n");
        pcap_close(handle);
        return 1;
    }

    if (pcap_compile(handle, &filter,
                     "ip and tcp port 1502",
                     1, PCAP_NETMASK_UNKNOWN) == -1)
    {
        printf("Filter compilation failed: %s\n",
               pcap_geterr(handle));
        pcap_close(handle);
        return 1;
    }

    if (pcap_setfilter(handle, &filter) == -1)
    {
        printf("Filter installation failed: %s\n",
               pcap_geterr(handle));
        pcap_freecode(&filter);
        pcap_close(handle);
        return 1;
    }

    pcap_freecode(&filter);

    printf("NetGuard-RT Modbus Monitor Started\n");
    printf("Monitoring TCP Port 1502\n");
    printf("Waiting for Modbus traffic...\n");

    int result = pcap_loop(handle, -1,
                           packet_handler, NULL);

    if (result == -1)
        fprintf(stderr, "%s\n", pcap_geterr(handle));

    pcap_close(handle);

    return result == -1 ? 1 : 0;
}
