#ifndef CAPTURE_H
#define CAPTURE_H

void *capture_thread(void *arg);
void *analysis_thread(void *arg);

void capture_set_filter(const char *expression);
void capture_request_stop(void);
void capture_signal_done(void);
void capture_cleanup(void);
int capture_failed(void);

#endif
