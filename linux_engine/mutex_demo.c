#include <stdio.h>
#include <pthread.h>

int packet_count = 0;
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
void *capture_thread(void *arg)
{
(void)arg;
for(int i = 0; i<100000; i++)
{
pthread_mutex_lock(&lock);
packet_count++;
pthread_mutex_unlock(&lock);
}
return NULL;
}

void *analysis_thread(void *arg)
{
(void)arg;
for(int i = 0; i<100000; i++)
{
pthread_mutex_lock(&lock);
packet_count++;
pthread_mutex_unlock(&lock);
}
return NULL;
}

int main()
{
pthread_t t1, t2;
pthread_create(&t1, NULL, capture_thread, NULL);
pthread_create(&t2, NULL, analysis_thread, NULL);

pthread_join(t1, NULL);
pthread_join(t2, NULL);

printf("Expected Count: 200000\n");
printf("Actual Count: %d\n", packet_count);

pthread_mutex_destroy(&lock);

return 0;
}

