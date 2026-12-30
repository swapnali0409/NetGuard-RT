#include "capture.h"
#include "ips.h"
#include "notification.h"

#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <errno.h>
#include <time.h>

static sigset_t shutdown_signals;

static atomic_bool shutdown_finished = false;
static atomic_bool signal_wait_failed = false;

static void *signal_worker(void *arg)
{
    (void)arg;

    const struct timespec interval = {0, 200000000};

    while (!atomic_load(&shutdown_finished))
    {
        int sig = sigtimedwait(
            &shutdown_signals, NULL, &interval
        );

        if (sig == SIGINT || sig == SIGTERM)
        {
            capture_request_stop();

            printf("\n[SIGNAL] %s received\n",
                   sig == SIGINT ? "SIGINT" : "SIGTERM");

            printf("[SHUTDOWN] Graceful shutdown requested\n");

            return NULL;
        }

        if (sig == -1 &&
            errno != EAGAIN &&
            errno != EINTR)
        {
            perror("Signal wait failed");

            atomic_store(&signal_wait_failed, true);
            capture_request_stop();

            return NULL;
        }
    }

    return NULL;
}

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc == 2 && strcmp(argv[1], "--help") == 0)
    {
        printf("Usage: %s [BPF filter]\n", argv[0]);
        printf("Example: %s \"tcp port 1502\"\n", argv[0]);
        return 0;
    }

    if (argc > 2)
    {
        fprintf(stderr, "Too many command-line arguments\n");
        return 2;
    }

    if (argc == 2)
    {
        if (argv[1][0] == '\0' || strlen(argv[1]) > 4096)
        {
            fprintf(stderr, "Invalid BPF filter length\n");
            return 2;
        }

        capture_set_filter(argv[1]);
    }

    sigemptyset(&shutdown_signals);
    sigaddset(&shutdown_signals, SIGINT);
    sigaddset(&shutdown_signals, SIGTERM);

    if (pthread_sigmask(SIG_BLOCK,
                        &shutdown_signals, NULL) != 0)
    {
        fprintf(stderr, "Signal mask setup failed\n");
        return 1;
    }

    pthread_t signals;
    pthread_t capture;
    pthread_t analysis;
    pthread_t expiration;

    bool expiration_started = false;
    bool analysis_started = false;

    int result = 1;

    printf("===== NetGuard-RT Engine =====\n");

    if (pthread_create(&signals, NULL,
                       signal_worker, NULL) != 0)
    {
        fprintf(stderr, "Signal thread creation failed\n");
        return 1;
    }

    if (pthread_create(&expiration, NULL,
                       expiration_thread, NULL) != 0)
    {
        fprintf(stderr, "Expiration thread creation failed\n");
        goto cleanup;
    }

    expiration_started = true;

    if (pthread_create(&analysis, NULL,
                       analysis_thread, NULL) != 0)
    {
        fprintf(stderr, "Analysis thread creation failed\n");
        goto cleanup;
    }

    analysis_started = true;

    if (pthread_create(&capture, NULL,
                       capture_thread, NULL) != 0)
    {
        fprintf(stderr, "Capture thread creation failed\n");

        capture_signal_done();

        goto cleanup;
    }

    if (notification_start() != 0)
        fprintf(stderr, "Heartbeat thread creation failed\n");

    pthread_join(capture, NULL);

    result = capture_failed() ? 1 : 0;

cleanup:

    if (analysis_started)
        pthread_join(analysis, NULL);

    atomic_store(&shutdown_finished, true);
    pthread_join(signals, NULL);

    if (atomic_load(&signal_wait_failed))
        result = 1;

    if (expiration_started)
    {
        ips_stop_expiration();
        pthread_join(expiration, NULL);
    }

    notification_stop();

    ips_cleanup();
    capture_cleanup();

    if (result != 0)
    {
        fprintf(stderr, "\nEngine stopped with errors\n");
        return result;
    }

    printf("\n[SHUTDOWN] Resources released successfully\n");
    printf("Packet processing completed\n");

    return 0;
}
