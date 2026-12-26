#ifndef KERNEL_EVENT_H
#define KERNEL_EVENT_H

int kernel_event_publish(const char *alert_type,
                         const char *src_ip);

#endif
