#ifndef IPS_H
#define IPS_H

void block_ip(const char *ip);
void remove_expired_ips(void);
int is_protected_ip(const char *ip);


void *expiration_thread(void *arg);
void ips_stop_expiration(void);
void ips_cleanup(void);
int enforce_lab_block(const char *ip);

#endif

