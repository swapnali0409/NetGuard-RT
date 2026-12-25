#include <stdio.h>
#include <arpa/inet.h>
#include <stdint.h>
#include "parser.h"
#include "ids.h"

void inspect_modbus(const uint8_t *payload, unsigned int payload_len, unsigned int src_port, unsigned int dst_port, const char *src_ip);

void analyze_packet(Packet *packet)
{
    unsigned char *data = packet->data;

    if(packet->length < 34)
        return;

    unsigned int ethertype =
        (data[12] << 8) | data[13];

    if(ethertype != 0x0800)
        return;

    unsigned char *ip = data + 14;

    unsigned int version = ip[0] >> 4;

    unsigned int ihl = (ip[0] & 0x0F) * 4;

    if(version != 4 || ihl < 20 ||
       packet->length < 14 + ihl)
        return;

    unsigned int total_length =
        (ip[2] << 8) | ip[3];

    if(total_length < ihl ||
       packet->length < 14 + total_length)
        return;

    unsigned int ttl = ip[8];

    unsigned int protocol = ip[9];

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];

    if(inet_ntop(AF_INET, ip + 12,
                 src_ip, sizeof(src_ip)) == NULL)
        return;

    if(inet_ntop(AF_INET, ip + 16,
                 dst_ip, sizeof(dst_ip)) == NULL)
        return;

    printf("\n========== PACKET ==========\n");

    printf("Packet Length : %u bytes\n",
           packet->length);

    printf("Source IP     : %s\n", src_ip);

    printf("Destination IP: %s\n", dst_ip);

    printf("TTL           : %u\n", ttl);

    printf("IP Length     : %u bytes\n",
           total_length);

    unsigned int fragment =
        (ip[6] << 8) | ip[7];

    if(fragment & 0x3FFF)
    {
        printf("Fragmented IPv4 packet\n");
        printf("============================\n");
        return;
    }

    unsigned char *transport = ip + ihl;

    unsigned int transport_length =
        total_length - ihl;

    /* TCP parsing */

    if(protocol == 6)
    {
        if(transport_length < 20)
            return;

        unsigned int src_port =
            (transport[0] << 8) | transport[1];

        unsigned int dst_port =
            (transport[2] << 8) | transport[3];

        unsigned int tcp_header =
            (transport[12] >> 4) * 4;

        if(tcp_header < 20 ||
           tcp_header > transport_length)
            return;

        unsigned char flags = transport[13];
       detect_tcp_attack(flags,src_ip);
if((flags & 0x12)==0x02)
{
detect_port_scan(src_ip, dst_port);
}

        printf("Protocol      : TCP\n");

        printf("Source Port   : %u\n", src_port);

        printf("Dest Port     : %u\n", dst_port);

        printf("TCP Flags     : ");

        if(flags & 0x01) printf("FIN ");
        if(flags & 0x02) printf("SYN ");
        if(flags & 0x04) printf("RST ");
        if(flags & 0x08) printf("PSH ");
        if(flags & 0x10) printf("ACK ");
        if(flags & 0x20) printf("URG ");
        if(flags & 0x40) printf("ECE ");
        if(flags & 0x80) printf("CWR ");

        printf("\n");

        printf("Payload Length: %u bytes\n",
               transport_length - tcp_header);
inspect_modbus(
    transport + tcp_header,
    transport_length - tcp_header,
    src_port,
    dst_port,
    src_ip
);
    }

    /* UDP parsing */

    else if(protocol == 17)
    {
        if(transport_length < 8)
            return;

        unsigned int src_port =
            (transport[0] << 8) | transport[1];

        unsigned int dst_port =
            (transport[2] << 8) | transport[3];

        unsigned int udp_length =
            (transport[4] << 8) | transport[5];

        if(udp_length < 8 ||
           udp_length > transport_length)
            return;

        printf("Protocol      : UDP\n");

        printf("Source Port   : %u\n", src_port);

        printf("Dest Port     : %u\n", dst_port);

        printf("UDP Length    : %u bytes\n",
               udp_length);

        printf("Payload Length: %u bytes\n",
               udp_length - 8);
    }

    /* ICMP parsing */

    else if(protocol == 1)
    {
        if(transport_length < 8)
            return;
unsigned char type = transport[0];
/*unsigned char code = transport[1];*/
detect_icmp_flood(type,src_ip);
        printf("Protocol      : ICMP\n");

        printf("ICMP Type     : %u\n",
               transport[0]);

        printf("ICMP Code     : %u\n",
               transport[1]);

        if(transport[0] == 8)
        {
            printf("Message       : Echo Request\n");

            printf("Data Length   : %u bytes\n",
                   transport_length - 8);
        }
        else if(transport[0] == 0)
        {
            printf("Message       : Echo Reply\n");

            printf("Data Length   : %u bytes\n",
                   transport_length - 8);
        }
    }

    /* Other protocols */

    else
    {
        printf("Protocol      : Other (%u)\n",
               protocol);
    }

    printf("============================\n");
}
