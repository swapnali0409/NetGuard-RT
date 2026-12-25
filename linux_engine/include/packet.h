#ifndef PACKET_H
#define PACKET_H

#define MAX_PACKET_SIZE 65535

typedef struct
{
    unsigned int length;
    unsigned char data[MAX_PACKET_SIZE];

} Packet;

#endif
