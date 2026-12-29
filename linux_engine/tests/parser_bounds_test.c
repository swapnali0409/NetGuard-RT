#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>

#include "parser.h"
#include "ids.h"
#include "modbus_inspection.h"

static unsigned int callbacks;
static unsigned int passed;

void detect_tcp_attack(unsigned char flags, const char *ip)
{
    (void)flags;
    (void)ip;
    callbacks++;
}

void detect_port_scan(const char *ip, unsigned int port)
{
    (void)ip;
    (void)port;
    callbacks++;
}

void detect_icmp_flood(unsigned char type, const char *ip)
{
    (void)type;
    (void)ip;
    callbacks++;
}

void inspect_modbus(const uint8_t *payload,
                    unsigned int length,
                    unsigned int src_port,
                    unsigned int dst_port,
                    const char *src_ip)
{
    (void)payload;
    (void)length;
    (void)src_port;
    (void)dst_port;
    (void)src_ip;
    callbacks++;
}

static void prepare(Packet *p, unsigned int protocol,
                    unsigned int length)
{
    memset(p, 0, sizeof(*p));
    p->length = 14 + length;

    p->data[12] = 0x08;
    p->data[13] = 0x00;
    p->data[14] = 0x45;
    p->data[16] = length >> 8;
    p->data[17] = length & 0xFF;
    p->data[22] = 64;
    p->data[23] = protocol;
    p->data[26] = 127;
    p->data[29] = 1;
    p->data[30] = 127;
    p->data[33] = 1;
}

static void check(const char *name, Packet *p,
                  unsigned int expected)
{
    callbacks = 0;
    analyze_packet(p);
    assert(callbacks == expected);
    printf("[PASS] %s\n", name);
    passed++;
}

int main(void)
{
    Packet p;

    check("NULL packet", NULL, 0);

    prepare(&p, 6, 40);
    p.length = sizeof(p.data) + 1;
    check("Oversized declared length", &p, 0);

    prepare(&p, 6, 40);
    p.length = 10;
    check("Truncated Ethernet header", &p, 0);

    prepare(&p, 6, 40);
    p.data[14] = 0x65;
    check("Invalid IP version", &p, 0);

    prepare(&p, 6, 40);
    p.data[14] = 0x44;
    check("Invalid IPv4 header length", &p, 0);

    prepare(&p, 6, 40);
    p.length = 35;
    check("Truncated IPv4 payload", &p, 0);

    prepare(&p, 6, 10);
    p.length = 34;
    check("Invalid IPv4 total length", &p, 0);

    prepare(&p, 6, 40);
    p.data[20] = 0x20;
    check("Fragmented IPv4 packet", &p, 0);

    prepare(&p, 6, 30);
    check("Truncated TCP header", &p, 0);

    prepare(&p, 6, 40);
    p.data[46] = 0x40;
    check("Invalid TCP header offset", &p, 0);

    prepare(&p, 6, 40);
    p.data[46] = 0xF0;
    check("TCP header exceeds payload", &p, 0);

    prepare(&p, 17, 24);
    check("Truncated UDP header", &p, 0);

    prepare(&p, 17, 28);
    p.data[39] = 4;
    check("Invalid UDP length", &p, 0);

    prepare(&p, 17, 28);
    p.data[39] = 64;
    check("UDP length exceeds payload", &p, 0);

    prepare(&p, 1, 24);
    check("Truncated ICMP header", &p, 0);

    prepare(&p, 6, 40);
    p.data[46] = 0x50;
    p.data[47] = 0x02;
    check("Valid TCP SYN packet", &p, 3);

    prepare(&p, 1, 28);
    p.data[34] = 8;
    check("Valid ICMP echo request", &p, 1);

    prepare(&p, 17, 28);
    p.data[39] = 8;
    check("Valid UDP packet", &p, 0);

    printf("\n===== TEST SUMMARY =====\n");
    printf("Passed: %u\n", passed);
    printf("Failed: 0\n");

    return 0;
}
