#ifndef IPS_H
#define IPS_H

void block_ip(const char *ip);
void remove_expired_ips(void);
int is_protected_ip(const char *ip);

#endif
