#include <stdio.h>
#include <pthread.h>
#include <unistd.h>

int packet_ready = 0;
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t cond = PTHREAD_COND_INITIALIZER;

void *capture_thread(void *arg)
{
(void)arg;
sleep(3);
pthread_mutex_lock(&lock);
packet_ready = 1;
printf("Capture: Packet received\n");
pthread_cond_signal(&cond);
pthread_mutex_unlock(&lock);

return NULL;
}

void *analysis_thread(void *arg)
{
(void)arg;
pthread_mutex_lock(&lock);
while(packet_ready == 0)
{
printf("Analysis: Waitibg for packet\n");
pthread_cond_wait(&cond, &lock);
}

printf("Analysis: Processing packet\n");
packet_ready = 0;
pthread_mutex_unlock(&lock);
return NULL;
}
int main()
{
pthread_t t1, t2;
pthread_create(&t1, NULL, capture_thread, NULL);
pthread_create(&t2 , NULL, analysis_thread, NULL);

pthread_join(t1,NULL);
pthread_join(t2, NULL);

pthread_mutex_destroy(&lock);
pthread_cond_destroy(&cond);

printf("Processing completed\n");
return 0;
}

