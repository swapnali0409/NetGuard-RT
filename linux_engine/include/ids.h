#ifndef IDS_H
#define IDS_H

void detect_tcp_attack(unsigned char flags,
                       const char *src_ip);

void detect_icmp_flood(unsigned char type,
                       const char *src_ip);

void detect_port_scan(const char *src_ip,
                      unsigned int dst_port);

#endif
