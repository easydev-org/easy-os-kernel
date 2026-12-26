/* Native Linux IPC microbenchmark (reference row of bench/run_bench.sh).
 *
 * Measures the same two round-trips easyrt's base-linux backend is built on:
 *   1. Call+ReplyRecv: AF_UNIX SOCK_SEQPACKET ping-pong over a socketpair
 *      between a parent and a forked child (write+read both ways).
 *   2. Notification signal+wait: eventfd write + read in one thread.
 *
 * Build: gcc -O2 -o build/linux_native_ipc bench/linux_native_ipc.c
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/eventfd.h>
#include <sys/wait.h>
#include <time.h>

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int main(void) {
    const uint64_t N = 200000;
    const uint64_t WARM = 2000;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) != 0) { perror("socketpair"); return 1; }
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }
    if (pid == 0) {
        uint64_t w;
        for (;;) {
            ssize_t r = read(sv[1], &w, sizeof w);
            if (r != (ssize_t)sizeof w) _exit(2);
            if (w == 0xFFFF) { uint64_t z = 0; (void)!write(sv[1], &z, sizeof z); _exit(0); }
            w++;
            if (write(sv[1], &w, sizeof w) != (ssize_t)sizeof w) _exit(3);
        }
    }
    uint64_t w = 41;
    for (uint64_t i = 0; i < WARM; i++) {
        uint64_t r;
        if (write(sv[0], &w, sizeof w) != (ssize_t)sizeof w) return 4;
        if (read(sv[0], &r, sizeof r) != (ssize_t)sizeof r) return 5;
        if (r != 42) return 6;
    }
    uint64_t t0 = mono_ns();
    for (uint64_t i = 0; i < N; i++) {
        uint64_t r;
        if (write(sv[0], &w, sizeof w) != (ssize_t)sizeof w) return 7;
        if (read(sv[0], &r, sizeof r) != (ssize_t)sizeof r) return 8;
        if (r != 42) return 9;
    }
    uint64_t t1 = mono_ns();
    printf("call_roundtrip_ns_per_op=%llu\n", (unsigned long long)((t1 - t0) / N));
    uint64_t stop = 0xFFFF;
    (void)!write(sv[0], &stop, sizeof stop);
    uint64_t z; (void)!read(sv[0], &z, sizeof z);
    waitpid(pid, NULL, 0);
    close(sv[0]); close(sv[1]);

    int efd = eventfd(0, 0);
    if (efd < 0) { perror("eventfd"); return 10; }
    uint64_t one = 1, v;
    for (uint64_t i = 0; i < WARM; i++) {
        if (write(efd, &one, sizeof one) != (ssize_t)sizeof one) return 11;
        if (read(efd, &v, sizeof v) != (ssize_t)sizeof v) return 12;
    }
    t0 = mono_ns();
    for (uint64_t i = 0; i < N; i++) {
        if (write(efd, &one, sizeof one) != (ssize_t)sizeof one) return 13;
        if (read(efd, &v, sizeof v) != (ssize_t)sizeof v) return 14;
    }
    t1 = mono_ns();
    printf("notify_roundtrip_ns_per_op=%llu\n", (unsigned long long)((t1 - t0) / N));
    close(efd);
    return 0;
}
