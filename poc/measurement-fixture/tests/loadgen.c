/*
 * Local self-test sender. Not part of the fixture's measurement path: this
 * only blasts fixed-size frames into a veth pair inside a private netns so the
 * fixture's receive and accounting paths can be exercised without touching a
 * real interface or sending anything outward.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int signo)
{
    (void)signo;
    g_stop = 1;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv)
{
    const char *iface = NULL;
    unsigned long long pps = 100000;
    unsigned seconds = 5;
    unsigned frame_len = 60;
    int fd;
    int ifindex;
    struct sockaddr_ll address;
    unsigned char frame[2048];
    unsigned long long total;
    unsigned long long sent = 0;
    unsigned long long errors = 0;
    uint64_t start;
    uint64_t next_deadline;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--iface") == 0 && i + 1 < argc) {
            iface = argv[++i];
        } else if (strcmp(argv[i], "--pps") == 0 && i + 1 < argc) {
            pps = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            seconds = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--frame-len") == 0 && i + 1 < argc) {
            frame_len = (unsigned)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "loadgen: unknown argument '%s'\n", argv[i]);
            return 2;
        }
    }
    if (iface == NULL || pps == 0 || seconds == 0 || frame_len < 14 ||
        frame_len > sizeof frame) {
        fprintf(stderr,
                "usage: loadgen --iface NAME [--pps N] [--seconds N] "
                "[--frame-len N]\n");
        return 2;
    }

    ifindex = (int)if_nametoindex(iface);
    if (ifindex <= 0) {
        fprintf(stderr, "loadgen: no such interface '%s'\n", iface);
        return 1;
    }
    fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        perror("loadgen: socket");
        return 1;
    }
    memset(&address, 0, sizeof address);
    address.sll_family = AF_PACKET;
    address.sll_ifindex = ifindex;
    address.sll_halen = ETH_ALEN;
    memset(address.sll_addr, 0xff, ETH_ALEN);

    memset(frame, 0x5a, sizeof frame);
    memset(frame, 0xff, 6);
    frame[6] = 0x02;
    frame[7] = 0x00;
    frame[8] = 0x00;
    frame[9] = 0x00;
    frame[10] = 0x00;
    frame[11] = 0x01;
    frame[12] = 0x08;
    frame[13] = 0x00;

    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);

    total = pps * seconds;
    unsigned long long batch = pps / 1000ull;
    if (batch == 0) {
        batch = 1;
    }
    start = now_ns();
    next_deadline = start;
    while (sent < total && !g_stop) {
        unsigned long long burst = total - sent;
        if (burst > batch) {
            burst = batch;
        }
        for (unsigned long long i = 0; i < burst; i++) {
            ssize_t result = sendto(fd, frame, frame_len, 0,
                                    (const struct sockaddr *)&address,
                                    sizeof address);
            if (result < 0) {
                errors++;
            }
        }
        sent += burst;

        next_deadline += 1000000ull;
        struct timespec deadline = {
            .tv_sec = (time_t)(next_deadline / 1000000000ull),
            .tv_nsec = (long)(next_deadline % 1000000000ull),
        };
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL) ==
                   EINTR &&
               !g_stop) {
        }
    }
    uint64_t elapsed_ns = now_ns() - start;
    double elapsed = (double)elapsed_ns / 1e9;
    printf("loadgen: sent=%llu errors=%llu frames=%u B elapsed=%.3f s "
           "actual=%.0f pps\n",
           sent, errors, frame_len, elapsed,
           elapsed > 0.0 ? (double)sent / elapsed : 0.0);
    close(fd);
    return errors == 0 ? 0 : 1;
}
