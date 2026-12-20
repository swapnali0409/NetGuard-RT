#include <stdio.h>
#include <time.h>

void detect_icmp_flood(unsigned char type)
{
    static unsigned int icmp_count = 0;
    static time_t window_start = 0;

    time_t current_time = time(NULL);

    if (type != 8)
        return;

    if (current_time != window_start)
    {
        window_start = current_time;
        icmp_count = 0;
    }

    icmp_count++;

    printf("ICMP Request Count: %u\n", icmp_count);

    if (icmp_count == 11)
    {
        printf("[ALERT] Possible ICMP Flood Detected!\n");
    }
}

int main()
{
    for (int i = 0; i < 15; i++)
    {
        detect_icmp_flood(8);
    }

    return 0;
}
