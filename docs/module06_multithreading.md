# Module 6 - Multithreaded Packet Capture and Processing

## Objective
Separate packet acquisition from packet analysis so the two responsibilities can run concurrently.

## Source files
- [thread_demo.c](../linux_engine/thread_demo.c)
- [mutex_demo.c](../linux_engine/mutex_demo.c)
- [condition_demo.c](../linux_engine/condition_demo.c)
- [producer_consumer.c](../linux_engine/producer_consumer.c)
- [multithreading_capture.c](../linux_engine/multithreading_capture.c)
- [netguard_engine.c](../linux_engine/netguard_engine.c)

## Architecture
```text
Capture thread (producer)
          |
     Bounded queue
   mutex + not_empty
         + not_full
          |
Analysis thread (consumer)
          |
   Protocol parser
```

## Implementation
- Practiced creating and joining POSIX threads in small examples.
- Protected shared queue state with a mutex.
- Used condition variables for empty and full queue conditions.
- Implemented a circular queue using front, rear and count.
- Added capture completion signaling and thread cleanup.
- Applied BPF capture filters with libpcap.

The original threaded engine used a queue of 10 packet buffers, a maximum packet size of 65,535 bytes and an eight-packet capture limit.

## Important commands
```bash
cd linux_engine
gcc -Wall -Wextra netguard_engine.c -o netguard_engine -lpcap -pthread
sudo ./netguard_engine "icmp"
```

## Learning outcome
`pthread_create()`, `pthread_join()`, `pthread_mutex_lock()`, `pthread_mutex_unlock()`, `pthread_cond_wait()`, `pthread_cond_signal()`, race conditions, synchronization and bounded queues.

## Verified results
Thread and synchronization examples and the integrated packet-monitoring engine were implemented. No throughput or hard real-time guarantee was established.

## Status
Completed; architecture further modularized in Module 13.

## Experimental results and validation

### POSIX thread demonstration

![Original terminal output showing capture and analysis threads completing](evidence/06-posix-threads.webp)

*Original terminal screenshot, 19 December 2026.*

Selected lines from the screenshot:

```text
NetGuard-RT Multithreading Demo
Capture Thread: Packet 1
Analysis Thread: Iteration 1
...
Capture Thread: Packet 5
Analysis Thread: Iteration 5
Both thread completed.
```

**Observation:** Both threads executed and completed. Interleaved output demonstrates concurrent execution, not a measured speedup or a guarantee of real-time scheduling. The bounded queue and synchronization primitives were added in subsequent development.
