
#ifndef NOTIFICATION_H
#define NOTIFICATION_H

void notify_stm32(const char *alert_type,
                  const char *src_ip);

int notification_start(void);
void notification_stop(void);

#endif
