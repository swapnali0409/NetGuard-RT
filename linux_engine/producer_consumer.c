#include <stdio.h>
#include <pthread.h>
#include <unistd.h>

#define QUEUE_SIZE 5
#define TOTAL_PACKETS 10

int queue[QUEUE_SIZE];

int front = 0;
int rear = 0;
int count = 0;

pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

pthread_cond_t not_empty = PTHREAD_COND_INITIALIZER;
pthread_cond_t not_full = PTHREAD_COND_INITIALIZER;

void *producer(void *arg)
{
    (void)arg;

    for(int i = 1; i <= TOTAL_PACKETS; i++)
    {
        pthread_mutex_lock(&lock);

        while(count == QUEUE_SIZE)
        {
            printf("Producer: Queue full\n");

            pthread_cond_wait(&not_full, &lock);
        }

        queue[rear] = i;

        rear = (rear + 1) % QUEUE_SIZE;

        count++;

        printf("Produced: Packet %d | Count: %d\n",
               i, count);

        pthread_cond_signal(&not_empty);

        pthread_mutex_unlock(&lock);
    }

    return NULL;
}

void *consumer(void *arg)
{
    (void)arg;

    for(int i = 0; i < TOTAL_PACKETS; i++)
    {
        pthread_mutex_lock(&lock);

        while(count == 0)
        {
            printf("Consumer: Queue empty\n");

            pthread_cond_wait(&not_empty, &lock);
        }

        int packet = queue[front];

        front = (front + 1) % QUEUE_SIZE;

        count--;

        printf("Consumed: Packet %d | Count: %d\n",
               packet, count);

        pthread_cond_signal(&not_full);

        pthread_mutex_unlock(&lock);

        sleep(1);
    }

    return NULL;
}

int main()
{
    pthread_t t1, t2;

    pthread_create(&t1, NULL, producer, NULL);

    pthread_create(&t2, NULL, consumer, NULL);

    pthread_join(t1, NULL);
    pthread_join(t2, NULL);

    pthread_mutex_destroy(&lock);

    pthread_cond_destroy(&not_empty);
    pthread_cond_destroy(&not_full);

    printf("All packets processed successfully\n");

    return 0;
}
