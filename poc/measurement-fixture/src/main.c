#include "fixture.h"

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

struct instance {
    struct instance_summary summary;
    int fd;
    unsigned char *ring;
    size_t ring_bytes;
    int fanout_id;
    uint64_t tick_frames;
    uint64_t tick_bytes;
    uint64_t total_frames;
    unsigned truncated_blocks;
};

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int signo)
{
    (void)signo;
    g_stop = 1;
}

static void install_signal_handlers(void)
{
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);
}

static int setup_instance(struct instance *instance, const struct options *opts,
                          unsigned index)
{
    int ifindex;
    int version = TPACKET_V3;
    int fanout_arg;
    struct tpacket_req3 request;
    struct sockaddr_ll address;

    memset(instance, 0, sizeof *instance);
    instance->summary.index = index + 1u;
    instance->fanout_id = options_fanout_id(index);
    instance->summary.fanout_id = instance->fanout_id;
    instance->fd = -1;

    ifindex = (int)if_nametoindex(opts->iface);
    if (ifindex <= 0) {
        fprintf(stderr, "%s: interface '%s' does not exist\n", FIXTURE_BANNER,
                opts->iface);
        return -1;
    }

    /*
     * Socket creation happens in the cgroup that already contains this
     * process. When the process is started with systemd-run, the cgroup and
     * its AllowedCPUs/MemoryMax/CPUQuota limits exist before this call, which
     * is exactly the accounting boundary the measurement needs.
     */
    instance->fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (instance->fd < 0) {
        fprintf(stderr, "%s: socket(AF_PACKET) failed: %s\n", FIXTURE_BANNER,
                strerror(errno));
        return -1;
    }
    if (setsockopt(instance->fd, SOL_PACKET, PACKET_VERSION, &version,
                   sizeof version) != 0) {
        fprintf(stderr, "%s: PACKET_VERSION TPACKET_V3 failed: %s\n",
                FIXTURE_BANNER, strerror(errno));
        return -1;
    }

    memset(&request, 0, sizeof request);
    request.tp_block_size = opts->block_size;
    request.tp_block_nr = opts->block_nr;
    request.tp_frame_size = opts->frame_size;
    request.tp_frame_nr =
        (opts->block_size / opts->frame_size) * opts->block_nr;
    request.tp_retire_blk_tov = opts->block_timeout_ms;
    if (setsockopt(instance->fd, SOL_PACKET, PACKET_RX_RING, &request,
                   sizeof request) != 0) {
        fprintf(stderr,
                "%s: PACKET_RX_RING failed (block_size=%u block_nr=%u "
                "frame_size=%u): %s\n",
                FIXTURE_BANNER, opts->block_size, opts->block_nr,
                opts->frame_size, strerror(errno));
        return -1;
    }

    instance->ring_bytes = (size_t)opts->block_size * opts->block_nr;
    instance->ring = mmap(NULL, instance->ring_bytes, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE, instance->fd, 0);
    if (instance->ring == MAP_FAILED) {
        instance->ring = NULL;
        fprintf(stderr, "%s: mmap of %zu B ring failed: %s\n", FIXTURE_BANNER,
                instance->ring_bytes, strerror(errno));
        return -1;
    }

    memset(&address, 0, sizeof address);
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = ifindex;
    if (bind(instance->fd, (const struct sockaddr *)&address,
             sizeof address) != 0) {
        fprintf(stderr, "%s: bind to '%s' failed: %s\n", FIXTURE_BANNER,
                opts->iface, strerror(errno));
        return -1;
    }

    /*
     * One group id per instance is the product shape being measured: the
     * groups are independent, so every instance receives the full stream
     * rather than a share of it.
     *
     * The fanout option is attached immediately after bind. On this kernel a
     * TPACKET_V3 socket that has not been bound yet rejects bind() with EINVAL
     * once PACKET_FANOUT is set, so the working order is bind then fanout.
     * Nothing is polled before every instance has its fanout group; the tiny
     * unbounded window only means a packet may be counted once in this
     * instance's ring before the group id exists.
     */
    fanout_arg = (PACKET_FANOUT_HASH << 16) |
                 (instance->fanout_id & 0xffff);
    if (setsockopt(instance->fd, SOL_PACKET, PACKET_FANOUT, &fanout_arg,
                   sizeof fanout_arg) != 0) {
        fprintf(stderr, "%s: PACKET_FANOUT id=%d type=HASH failed: %s\n",
                FIXTURE_BANNER, instance->fanout_id, strerror(errno));
        return -1;
    }
    return 0;
}

static void close_instance(struct instance *instance)
{
    if (instance->ring != NULL) {
        munmap(instance->ring, instance->ring_bytes);
        instance->ring = NULL;
    }
    if (instance->fd >= 0) {
        close(instance->fd);
        instance->fd = -1;
    }
}

static int read_packet_stats(int fd, struct packet_stats *stats)
{
    unsigned char buffer[3u * sizeof(uint32_t)];
    socklen_t length = sizeof buffer;

    for (;;) {
        if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, buffer, &length) == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
    /*
     * A wrong length would mean the kernel reset the counters but did not hand
     * them over. Refuse to continue rather than silently lose counts.
     */
    if (length != sizeof buffer) {
        errno = EPROTO;
        return -1;
    }
    return stats_parse_packet_stats(buffer, sizeof buffer, stats);
}

static void drain_instance(struct instance *instance, unsigned block_size,
                           unsigned block_nr)
{
    for (unsigned i = 0; i < block_nr; i++) {
        struct tpacket_block_desc *block =
            (struct tpacket_block_desc *)(instance->ring +
                                          (size_t)i * block_size);
        struct block_scan scan;
        uint32_t status =
            __atomic_load_n(&block->hdr.bh1.block_status, __ATOMIC_ACQUIRE);

        if ((status & TP_STATUS_USER) == 0) {
            continue;
        }
        if (ring_scan_block(block, block_size, &scan) != 0) {
            scan.frames = 0;
            scan.bytes = 0;
            scan.truncated = true;
        }
        if (scan.truncated) {
            instance->truncated_blocks++;
        }
        instance->tick_frames += scan.frames;
        instance->tick_bytes += scan.bytes;
        __atomic_store_n(&block->hdr.bh1.block_status, TP_STATUS_KERNEL,
                         __ATOMIC_RELEASE);
    }
}

static double cpu_budget_cores(const struct runtime_env *env)
{
    double budget = env->allowed_cpus > 0 ? (double)env->allowed_cpus : 1.0;
    if (env->cpu_quota_cores > 0.0 && env->cpu_quota_cores < budget) {
        budget = env->cpu_quota_cores;
    }
    return budget;
}

static void fill_jsonl(FILE *stats_file, const struct options *opts,
                       const struct runtime_env *env, const char *started_at)
{
    jsonl_header(stats_file, opts, env, started_at);
    fflush(stats_file);
}

static int make_parent_directories(const char *path)
{
    char copy[512];
    char *slash;
    size_t length = strlen(path);

    if (length >= sizeof copy) {
        return -1;
    }
    memcpy(copy, path, length + 1);
    slash = strrchr(copy, '/');
    if (slash == NULL) {
        return 0;
    }
    *slash = '\0';
    if (copy[0] == '\0') {
        return 0;
    }
    return util_mkdir_p(copy, 0750);
}

int main(int argc, char **argv)
{
    struct options opts;
    struct runtime_env env;
    struct instance instances[FIXTURE_MAX_INSTANCES];
    struct pollfd pollfds[FIXTURE_MAX_INSTANCES];
    struct run_summary run;
    char error[256];
    char started_at[32];
    unsigned instance_count;
    unsigned interval_ns;
    unsigned saturated_ticks = 0;
    uint64_t cpu_window_ns;
    uint64_t last_micro_ns;
    double last_micro_cpu = 0.0;
    double tick_peak_cores = 0.0;
    double tick_peak_utilization = 0.0;
    bool tick_saturated = false;
    FILE *stats_file = NULL;
    uint64_t run_start_ns;
    uint64_t next_tick_ns;
    uint64_t last_cpu_ns = 0;
    double last_cpu_seconds = 0.0;
    double budget = 1.0;
    bool fatal = false;
    int parse_result;

    parse_result = options_parse(argc, argv, &opts, error, sizeof error);
    if (parse_result == 1) {
        options_usage(stdout, argv[0]);
        return 0;
    }
    if (parse_result == 2) {
        printf("measurement-fixture %s (commit %s)\n", FIXTURE_VERSION,
               FIXTURE_COMMIT);
        return 0;
    }
    if (parse_result != 0) {
        fprintf(stderr, "%s\n%s: %s\n", FIXTURE_BANNER,
                argc > 0 ? argv[0] : "measurement-fixture", error);
        fprintf(stderr, "Try --help for usage.\n");
        return 2;
    }

    /*
     * The first line of normal startup output is always the banner. The tool
     * must never be mistaken for the capture entry point.
     */
    printf("%s\n", FIXTURE_BANNER);
    fflush(stdout);
    platform_read_env(&env);
    options_print(stdout, &opts);
    printf("cpuset:               %s (%u allowed CPUs)\n", env.cpuset,
           env.allowed_cpus);
    printf("memory limit:         %s\n", env.memory_limit);
    printf("cpu quota:            %s\n", env.cpu_quota);
    printf("kernel:               %s\n", env.kernel);
    printf("hostname:             %s\n", env.hostname);
    printf("commit/version:       %s / %s\n", FIXTURE_COMMIT, FIXTURE_VERSION);
    printf("cgroup note:          sockets are created after the process cgroup "
           "exists;\n                      start with systemd-run so "
           "AllowedCPUs=0-7, MemoryMax=16G\n                      and "
           "CPUQuota=800%% apply before the first socket.\n");

    install_signal_handlers();
    instance_count = opts.instances;
    for (unsigned i = 0; i < instance_count; i++) {
        if (setup_instance(&instances[i], &opts, i) != 0) {
            for (unsigned j = 0; j <= i; j++) {
                close_instance(&instances[j]);
            }
            return 1;
        }
        pollfds[i].fd = instances[i].fd;
        pollfds[i].events = POLLIN;
        pollfds[i].revents = 0;
        printf("instance %u: fanout_id=%d socket=%d ring=%zu B\n", i + 1,
               instances[i].fanout_id, instances[i].fd,
               instances[i].ring_bytes);
    }

    if (make_parent_directories(opts.stats_path) != 0) {
        fprintf(stderr, "%s: cannot create parent directory for '%s': %s\n",
                FIXTURE_BANNER, opts.stats_path, strerror(errno));
        goto fail;
    }
    stats_file = fopen(opts.stats_path, "w");
    if (stats_file == NULL) {
        fprintf(stderr, "%s: cannot open stats file '%s': %s\n", FIXTURE_BANNER,
                opts.stats_path, strerror(errno));
        goto fail;
    }
    util_iso8601_now(started_at, sizeof started_at);
    fill_jsonl(stats_file, &opts, &env, started_at);

    memset(&run, 0, sizeof run);
    run.opts = &opts;
    run.env = &env;
    run.instance_count = instance_count;
    for (unsigned i = 0; i < instance_count; i++) {
        run.instances[i].index = instances[i].summary.index;
        run.instances[i].fanout_id = instances[i].fanout_id;
    }
    budget = cpu_budget_cores(&env);
    run.cpu_budget_cores = budget;
    run.cpu_budget_matches_documented =
        fabs(budget - (double)FIXTURE_DOCUMENTED_CPU_BUDGET) < 1e-9;
    if (!run.cpu_budget_matches_documented) {
        printf("WARNING: allowed CPU budget is %.2f cores, not the documented "
               "%u; conclusions will be INCONCLUSIVE.\n",
               budget, (unsigned)FIXTURE_DOCUMENTED_CPU_BUDGET);
    }

    interval_ns = opts.interval_ms * 1000000u;
    cpu_window_ns = opts.cpu_window_ms * 1000000u;
    run_start_ns = util_now_monotonic_ns();
    next_tick_ns = run_start_ns + interval_ns;
    last_cpu_seconds = util_process_cpu_seconds();
    last_cpu_ns = run_start_ns;
    last_micro_ns = run_start_ns;
    last_micro_cpu = last_cpu_seconds;
    run.cpu_peak_window_ms = opts.cpu_window_ms;

    while (!g_stop) {
        uint64_t now = util_now_monotonic_ns();
        uint64_t run_elapsed = now - run_start_ns;
        int timeout_ms;
        int poll_result;

        if (opts.duration_sec > 0 &&
            run_elapsed >= (uint64_t)opts.duration_sec * 1000000000ull) {
            break;
        }
        {
            uint64_t next_wake_ns = next_tick_ns;
            uint64_t next_micro_ns = last_micro_ns + cpu_window_ns;
            if (next_micro_ns < next_wake_ns) {
                next_wake_ns = next_micro_ns;
            }
            if (now >= next_wake_ns) {
                timeout_ms = 0;
            } else {
                uint64_t until_wake_ns = next_wake_ns - now;
                uint64_t until_wake_ms =
                    (until_wake_ns + 999999ull) / 1000000ull;
                timeout_ms = (int)(until_wake_ms > 1000 ? 1000 : until_wake_ms);
            }
        }

        poll_result = poll(pollfds, instance_count, timeout_ms);
        if (poll_result < 0 && errno != EINTR) {
            fprintf(stderr, "%s: poll failed: %s\n", FIXTURE_BANNER,
                    strerror(errno));
            fatal = true;
            break;
        }
        if (poll_result > 0) {
            for (unsigned i = 0; i < instance_count; i++) {
                if ((pollfds[i].revents & (POLLIN | POLLERR)) != 0) {
                    drain_instance(&instances[i], opts.block_size,
                                   opts.block_nr);
                }
            }
        }

        now = util_now_monotonic_ns();
        if (now - last_micro_ns >= cpu_window_ns) {
            double micro_cpu = util_process_cpu_seconds();
            double micro_seconds =
                (double)(now - last_micro_ns) / 1e9;
            double micro_cores =
                micro_seconds > 0.0
                    ? (micro_cpu - last_micro_cpu) / micro_seconds
                    : 0.0;
            double micro_utilization =
                budget > 0.0 ? micro_cores / budget : 0.0;
            if (micro_cores > tick_peak_cores) {
                tick_peak_cores = micro_cores;
            }
            if (micro_utilization > tick_peak_utilization) {
                tick_peak_utilization = micro_utilization;
            }
            if (budget > 0.0 &&
                micro_utilization >=
                    (double)FIXTURE_SATURATION_PERCENT / 100.0) {
                tick_saturated = true;
            }
            last_micro_cpu = micro_cpu;
            last_micro_ns = now;
        }
        if (now < next_tick_ns) {
            continue;
        }

        uint64_t window_ns = now - last_cpu_ns;
        double cpu_now = util_process_cpu_seconds();
        double cpu_delta = cpu_now - last_cpu_seconds;
        double cores = window_ns > 0 ? cpu_delta / ((double)window_ns / 1e9) : 0.0;
        double utilization = budget > 0.0 ? cores / budget : 0.0;
        double peak_cores = tick_peak_cores > 0.0 ? tick_peak_cores : cores;
        double peak_utilization =
            tick_peak_utilization > 0.0 ? tick_peak_utilization : utilization;
        bool saturated = tick_saturated ||
                         (tick_peak_cores == 0.0 &&
                          budget > 0.0 &&
                          utilization >=
                              (double)FIXTURE_SATURATION_PERCENT / 100.0);
        uint64_t total_window_pps = 0;

        for (unsigned i = 0; i < instance_count; i++) {
            struct instance *instance = &instances[i];
            struct packet_stats kernel_stats;
            struct interval_sample sample;

            if (read_packet_stats(instance->fd, &kernel_stats) != 0) {
                char message[160];
                snprintf(message, sizeof message,
                         "PACKET_STATISTICS read failed: %s", strerror(errno));
                jsonl_error(stats_file, &opts,
                            (double)(now - run_start_ns) / 1e9,
                            "kernel-stats", message);
                fflush(stats_file);
                fprintf(stderr, "%s: instance %u %s\n", FIXTURE_BANNER,
                        instance->summary.index, message);
                fatal = true;
                break;
            }

            stats_make_sample(&sample, kernel_stats.tp_packets,
                              instance->tick_bytes, kernel_stats.tp_drops,
                              kernel_stats.tp_freeze_q_cnt,
                              instance->tick_frames, window_ns);
            sample.cpu_seconds = cpu_delta;
            sample.cpu_cores = cores;
            sample.cpu_utilization = utilization;
            sample.cpu_peak_cores = peak_cores;
            sample.cpu_peak_utilization = peak_utilization;
            sample.cpu_saturated = saturated;

            if (saturated) {
                instance->summary.saturated_samples++;
            }
            stats_totals_add(&instance->summary.totals, &sample);
            instance->total_frames += sample.frames_seen;
            if ((uint64_t)sample.pps > instance->summary.peak_pps) {
                instance->summary.peak_pps = (uint64_t)sample.pps;
            }
            total_window_pps += (uint64_t)sample.pps;

            jsonl_sample(stats_file, &opts, instance->summary.index,
                         instance->fanout_id,
                         (double)(now - run_start_ns) / 1e9, &sample,
                         &instance->summary.totals);
            printf("t=%.3fs instance=%u fanout=%d rx_packets=%llu "
                   "delivered_pps=%llu bytes=%llu tp_drops=%llu "
                   "tp_freeze_q_cnt=%llu pps=%llu cpu_peak=%.2f%s\n",
                   (double)(now - run_start_ns) / 1e9,
                   instance->summary.index, instance->fanout_id,
                   (unsigned long long)sample.packets,
                   (unsigned long long)sample.delivered_pps,
                   (unsigned long long)sample.bytes,
                   (unsigned long long)sample.drops,
                   (unsigned long long)sample.freeze,
                   (unsigned long long)sample.pps,
                   peak_cores,
                   saturated ? " fixture-cpu-saturated" : "");
            instance->tick_frames = 0;
            instance->tick_bytes = 0;
        }
        fflush(stats_file);
        fflush(stdout);
        if (fatal) {
            break;
        }
        if (total_window_pps > run.peak_total_pps) {
            run.peak_total_pps = total_window_pps;
        }
        run.sample_count++;
        run.elapsed_seconds = (double)(now - run_start_ns) / 1e9;
        if (saturated) {
            run.cpu_saturated = true;
            saturated_ticks++;
            if (saturated_ticks == 1) {
                printf("fixture CPU saturated: process used %.2f of %.2f "
                       "allowed cores; drops in this run are not attributed "
                       "to the receive path.\n",
                       cores, budget);
            }
        }
        if (peak_cores > run.peak_cpu_cores) {
            run.peak_cpu_cores = peak_cores;
        }
        if (peak_utilization > run.peak_cpu_utilization) {
            run.peak_cpu_utilization = peak_utilization;
        }
        last_cpu_seconds = cpu_now;
        last_cpu_ns = now;
        tick_peak_cores = 0.0;
        tick_peak_utilization = 0.0;
        tick_saturated = false;

        next_tick_ns += interval_ns;
        if (next_tick_ns <= now) {
            next_tick_ns = now + interval_ns;
        }
    }

    /*
     * Final drain and final counter read. PACKET_STATISTICS resets on every
     * read, so the final delta is added to the totals instead of being
     * discarded. The final partial interval is written as a sample too.
     */
    for (unsigned i = 0; i < instance_count; i++) {
        drain_instance(&instances[i], opts.block_size, opts.block_nr);
    }
    {
        uint64_t now = util_now_monotonic_ns();
        if (now - last_micro_ns >= cpu_window_ns) {
            double micro_cpu = util_process_cpu_seconds();
            double micro_seconds = (double)(now - last_micro_ns) / 1e9;
            double micro_cores =
                micro_seconds > 0.0
                    ? (micro_cpu - last_micro_cpu) / micro_seconds
                    : 0.0;
            double micro_utilization =
                budget > 0.0 ? micro_cores / budget : 0.0;
            if (micro_cores > tick_peak_cores) {
                tick_peak_cores = micro_cores;
            }
            if (micro_utilization > tick_peak_utilization) {
                tick_peak_utilization = micro_utilization;
            }
            if (budget > 0.0 &&
                micro_utilization >=
                    (double)FIXTURE_SATURATION_PERCENT / 100.0) {
                tick_saturated = true;
            }
            last_micro_cpu = micro_cpu;
            last_micro_ns = now;
        }
        uint64_t window_ns = now - last_cpu_ns;
        double cpu_now = util_process_cpu_seconds();
        double cpu_delta = cpu_now - last_cpu_seconds;
        double cores = window_ns > 0 ? cpu_delta / ((double)window_ns / 1e9) : 0.0;
        double utilization = budget > 0.0 ? cores / budget : 0.0;
        double peak_cores = tick_peak_cores > 0.0 ? tick_peak_cores : cores;
        double peak_utilization =
            tick_peak_utilization > 0.0 ? tick_peak_utilization : utilization;
        bool saturated = tick_saturated ||
                         (tick_peak_cores == 0.0 &&
                          budget > 0.0 &&
                          utilization >=
                              (double)FIXTURE_SATURATION_PERCENT / 100.0);
        uint64_t total_window_pps = 0;

        for (unsigned i = 0; i < instance_count; i++) {
            struct instance *instance = &instances[i];
            struct packet_stats kernel_stats;
            struct interval_sample sample;

            if (read_packet_stats(instance->fd, &kernel_stats) != 0) {
                if (stats_file != NULL) {
                    jsonl_error(stats_file, &opts,
                                (double)(now - run_start_ns) / 1e9,
                                "kernel-stats",
                                "final PACKET_STATISTICS read failed");
                    fflush(stats_file);
                }
                fatal = true;
                break;
            }
            stats_make_sample(&sample, kernel_stats.tp_packets,
                              instance->tick_bytes, kernel_stats.tp_drops,
                              kernel_stats.tp_freeze_q_cnt,
                              instance->tick_frames, window_ns);
            sample.cpu_seconds = cpu_delta;
            sample.cpu_cores = cores;
            sample.cpu_utilization = utilization;
            sample.cpu_peak_cores = peak_cores;
            sample.cpu_peak_utilization = peak_utilization;
            sample.cpu_saturated = saturated;
            if (saturated) {
                instance->summary.saturated_samples++;
                run.cpu_saturated = true;
            }
            stats_totals_add(&instance->summary.totals, &sample);
            if ((uint64_t)sample.pps > instance->summary.peak_pps) {
                instance->summary.peak_pps = (uint64_t)sample.pps;
            }
            total_window_pps += (uint64_t)sample.pps;
            if (stats_file != NULL) {
                jsonl_sample(stats_file, &opts, instance->summary.index,
                             instance->fanout_id,
                             (double)(now - run_start_ns) / 1e9, &sample,
                             &instance->summary.totals);
            }
            printf("t=%.3fs instance=%u fanout=%d rx_packets=%llu "
                   "delivered_pps=%llu bytes=%llu tp_drops=%llu "
                   "tp_freeze_q_cnt=%llu pps=%llu cpu_peak=%.2f (final)\n",
                   (double)(now - run_start_ns) / 1e9,
                   instance->summary.index, instance->fanout_id,
                   (unsigned long long)sample.packets,
                   (unsigned long long)sample.delivered_pps,
                   (unsigned long long)sample.bytes,
                   (unsigned long long)sample.drops,
                   (unsigned long long)sample.freeze,
                   (unsigned long long)sample.pps,
                   peak_cores);
            instance->tick_frames = 0;
            instance->tick_bytes = 0;
        }
        if (total_window_pps > run.peak_total_pps) {
            run.peak_total_pps = total_window_pps;
        }
        if (peak_cores > run.peak_cpu_cores) {
            run.peak_cpu_cores = peak_cores;
        }
        if (peak_utilization > run.peak_cpu_utilization) {
            run.peak_cpu_utilization = peak_utilization;
        }
        run.elapsed_seconds = (double)(now - run_start_ns) / 1e9;
        run.sample_count++;
        if (stats_file != NULL) {
            fflush(stats_file);
        }
    }

    for (unsigned i = 0; i < instance_count; i++) {
        run.instances[i] = instances[i].summary;
    }
    report_render(stdout, &run);
    if (stats_file != NULL) {
        fclose(stats_file);
        stats_file = NULL;
    }
    for (unsigned i = 0; i < instance_count; i++) {
        close_instance(&instances[i]);
    }
    return fatal ? 1 : 0;

fail:
    if (stats_file != NULL) {
        fclose(stats_file);
    }
    for (unsigned i = 0; i < instance_count; i++) {
        close_instance(&instances[i]);
    }
    return 1;
}
