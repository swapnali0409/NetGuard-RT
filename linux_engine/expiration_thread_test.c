#define main ips_original_main
#include "ips_engine.c"
#undef main

int main(void)
{
    pthread_t expiration;
    int active_count = 0;

    printf("\n===== EXPIRATION THREAD TEST =====\n");

    atomic_store(&expiration_running, 1);

    if (pthread_create(&expiration, NULL,
                       expiration_thread, NULL) != 0)
    {
        printf("Thread creation failed\n");
        return 1;
    }

    printf("\n===== BLOCKING TEST =====\n");

    block_ip("192.168.1.50");
    block_ip("192.168.1.60");

    printf("\nWaiting for automatic expiration...\n");

    sleep(BLOCK_DURATION + 2);

    pthread_mutex_lock(&blocklist_mutex);

    for (int i = 0; i < MAX_BLOCKED_IPS; i++)
    {
        if (blocklist[i].active)
        {
            active_count++;
        }
    }

    pthread_mutex_unlock(&blocklist_mutex);

    printf("\nRemaining blocked IPs: %d\n",
           active_count);

    atomic_store(&expiration_running, 0);

    pthread_join(expiration, NULL);

    pthread_mutex_destroy(&blocklist_mutex);

    if (active_count == 0)
    {
        printf("\n[PASS] Automatic expiration successful\n");
        return 0;
    }

    printf("\n[FAIL] Expired IPs still present\n");

    return 1;
}
