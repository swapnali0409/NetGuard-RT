#include "config.h"
#ifndef PACKET_H
#define PACKET_H


typedef struct
{
    unsigned int length;
    unsigned char data[MAX_PACKET_SIZE];

} Packet;

#endif
