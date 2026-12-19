#include <stdio.h>
#include <pthread.h>
#include <unistd.h>

void *capture_thread(void *arg)
{
(void)arg;
for(int i = 1; i<= 5; i++)
{
printf("Capture Thread: Packet %d\n",i);
sleep(1);
}
return NULL;
}

void *analysis_thread(void *arg)
{
(void)arg;
for(int i = 1; i<= 5; i++)
{
printf("Analysis Thread: Iteration %d\n",i);
sleep(1);
}
return NULL;
}

int main()
{
pthread_t t1,t2;
printf("NetGuard-RT Multithreading Demo\n");
pthread_create(&t1, NULL, capture_thread, NULL);
pthread_create(&t2, NULL, analysis_thread, NULL);

pthread_join(t1, NULL);
pthread_join(t2, NULL);

printf("Both thread completed.\n");
return 0;
}

