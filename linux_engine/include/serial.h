#ifndef SERIAL_H
#define SERIAL_H

int serial_open(const char *device);

int serial_send_event(int fd, char event);

int serial_send_security_event(int fd,
                               char event,
                               const char *src_ip);

int serial_send_heartbeat(int fd);

void serial_close(int fd);

#endif
