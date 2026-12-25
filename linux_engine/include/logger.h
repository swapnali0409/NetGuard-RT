#ifndef LOGGER_H
#define LOGGER_H

void log_alert(const char *alert_type,
               const char *src_ip);

void log_prevention(const char *action,
                    const char *ip);

#endif
