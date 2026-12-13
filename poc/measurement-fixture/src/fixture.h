/*
 * PoC measurement fixture, not the entry.
 *
 * This program exists for one measurement only: with 64 B wire frames at the
 * target rate, does the AF_PACKET TPACKET_V3 receive path itself drop inside a
 * documented 8-CPU budget? It is deliberately not the capture entry point, it
 * does not implement the frozen capture contract, and it has no product-facing
 * interface. It receives and counts; it does not reassemble, parse, forward,
 * or write pcap.
 *
 * Everything below is Linux-specific because the question is Linux-specific.
 */
#ifndef FIXTURE_H
#define FIXTURE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include <linux/if_packet.h>

#ifndef FIXTURE_VERSION
#define FIXTURE_VERSION "0.1.0"
#endif
#ifndef FIXTURE_COMMIT
#define FIXTURE_COMMIT "unknown"
#endif

#define FIXTURE_BANNER "PoC measurement fixture, not the entry"

#define FIXTURE_SCHEMA "measurement-fixture.v1"
#define FIXTURE_MAX_INSTANCES 4u
#define FIXTURE_MIN_IFACE_LEN 1u
#define FIXTURE_MAX_IFACE_LEN 15u

#define FIXTURE_DEFAULT_FRAME_SIZE 2048u
#define FIXTURE_DEFAULT_BLOCK_SIZE (1024u * 1024u)
#define FIXTURE_DEFAULT_BLOCK_NR 32u
#define FIXTURE_DEFAULT_SNAPLEN 96u
#define FIXTURE_DEFAULT_CAPTURED_FRAME_LEN 60u
#define FIXTURE_DEFAULT_INTERVAL_MS 1000u
#define FIXTURE_DEFAULT_BLOCK_TIMEOUT_MS 100u
#define FIXTURE_DEFAULT_CPU_WINDOW_MS 100u
#define FIXTURE_MIN_CPU_WINDOW_MS 10u
#define FIXTURE_MAX_CPU_WINDOW_MS 1000u

#define FIXTURE_MIN_FRAME_SIZE 2048u
#define FIXTURE_MAX_FRAME_SIZE (64u * 1024u)
#define FIXTURE_MIN_BLOCK_SIZE 4096u
#define FIXTURE_MAX_BLOCK_SIZE (64u * 1024u * 1024u)
#define FIXTURE_MAX_BLOCK_NR 4096u
#define FIXTURE_MIN_INTERVAL_MS 100u
#define FIXTURE_MAX_INTERVAL_MS 10000u
#define FIXTURE_MAX_DURATION_SEC 86400u
#define FIXTURE_MIN_BLOCK_TIMEOUT_MS 1u
#define FIXTURE_MAX_BLOCK_TIMEOUT_MS 5000u

#define FIXTURE_MIN_CAPTURED_FRAME_LEN 14u
#define FIXTURE_MAX_CAPTURED_FRAME_LEN 9216u
#define FIXTURE_FCS_BYTES 4u
/* 8 B preamble + SFD, 12 B inter-frame gap, 4 B FCS. */
#define FIXTURE_WIRE_OVERHEAD_BYTES 24u

/* 1e9 / (84 * 8): 64 B on the wire, FCS included, preamble/IFG excluded. */
#define FIXTURE_TARGET_PPS 1488095ull
#define FIXTURE_TARGET_BITS_PER_SECOND 1000000000ull
#define FIXTURE_DOCUMENTED_CPU_BUDGET 8u
#define FIXTURE_SATURATION_PERCENT 90u

enum fixture_mode {
    FIXTURE_MODE_UNSET = 0,
    FIXTURE_MODE_RATE_LIMITED,
    FIXTURE_MODE_TOPSPEED,
};

struct options {
    char iface[32];
    enum fixture_mode mode;
    unsigned instances;
    unsigned frame_size;
    unsigned block_size;
    unsigned block_nr;
    unsigned snaplen;
    unsigned captured_frame_len;
    unsigned interval_ms;
    unsigned block_timeout_ms;
    unsigned cpu_window_ms;
    unsigned duration_sec;
    char run_id[64];
    char stats_path[512];
};

struct runtime_env {
    char cpuset[128];
    unsigned allowed_cpus;
    char memory_limit[64];
    char cpu_quota[64];
    double cpu_quota_cores;
    char kernel[256];
    char hostname[64];
};

/* PACKET_STATISTICS for TPACKET_V3 is exactly three u32 values (12 bytes). */
struct packet_stats {
    uint32_t tp_packets;
    uint32_t tp_drops;
    uint32_t tp_freeze_q_cnt;
};

struct block_scan {
    uint64_t frames;
    uint64_t bytes;
    bool truncated;
};

struct instance_totals {
    uint64_t rx_packets;
    uint64_t delivered_packets;
    uint64_t bytes;
    uint64_t tp_drops;
    uint64_t freeze;
};

struct interval_sample {
    uint64_t packets;
    uint64_t delivered_packets;
    uint64_t bytes;
    uint64_t drops;
    uint64_t freeze;
    uint64_t frames_seen;
    double seconds;
    double pps;
    double delivered_pps;
    double cpu_seconds;
    double cpu_cores;
    double cpu_utilization;
    double cpu_peak_cores;
    double cpu_peak_utilization;
    bool cpu_saturated;
};

struct instance_summary {
    unsigned index;
    int fanout_id;
    struct instance_totals totals;
    uint64_t peak_pps;
    unsigned saturated_samples;
};

struct run_summary {
    const struct options *opts;
    struct instance_summary instances[FIXTURE_MAX_INSTANCES];
    unsigned instance_count;
    unsigned sample_count;
    double elapsed_seconds;
    uint64_t peak_total_pps;
    bool cpu_saturated;
    bool cpu_budget_matches_documented;
    double cpu_budget_cores;
    double peak_cpu_cores;
    double peak_cpu_utilization;
    unsigned cpu_peak_window_ms;
    const struct runtime_env *env;
};

enum fixture_verdict {
    FIXTURE_VERDICT_NOT_RUN = 0,
    FIXTURE_VERDICT_PASS,
    FIXTURE_VERDICT_DROPS,
    FIXTURE_VERDICT_CPU_SATURATED,
    FIXTURE_VERDICT_CPU_BUDGET,
    FIXTURE_VERDICT_ARRIVAL_LOW,
    FIXTURE_VERDICT_REFERENCE_ONLY
};

/* options.c */
void options_defaults(struct options *opts);
const char *options_mode_name(enum fixture_mode mode);
int options_parse(int argc, char **argv, struct options *opts, char *err,
                  size_t errlen);
void options_usage(FILE *out, const char *prog);
void options_print(FILE *out, const struct options *opts);
int options_fanout_id(unsigned index_zero_based);

/* stats.c */
int stats_parse_packet_stats(const void *buf, size_t len,
                             struct packet_stats *out);
uint64_t stats_pps(uint64_t packets, uint64_t window_ns);
void stats_totals_add(struct instance_totals *totals,
                      const struct interval_sample *sample);
void stats_make_sample(struct interval_sample *sample, uint64_t packets,
                       uint64_t bytes, uint64_t drops, uint64_t freeze,
                       uint64_t frames_seen, uint64_t window_ns);

/* ring.c */
int ring_scan_block(const void *block, size_t block_size,
                    struct block_scan *out);

/* jsonl.c */
void jsonl_header(FILE *out, const struct options *opts,
                  const struct runtime_env *env, const char *started_at);
void jsonl_sample(FILE *out, const struct options *opts, unsigned instance_index,
                  int fanout_id, double elapsed_seconds,
                  const struct interval_sample *sample,
                  const struct instance_totals *totals);
void jsonl_error(FILE *out, const struct options *opts,
                 double elapsed_seconds, const char *component,
                 const char *message);

/* report.c */
enum fixture_verdict report_verdict(const struct run_summary *run,
                                    const struct instance_summary *list,
                                    unsigned count);
const char *report_verdict_text(enum fixture_verdict verdict, char *buf,
                                size_t len);
double report_line_cost_bytes(unsigned captured_frame_len);
double report_wire_gbps(uint64_t packets_per_second,
                        unsigned captured_frame_len);
double report_line_rate_fraction(uint64_t packets_per_second,
                                 unsigned captured_frame_len);
void report_render(FILE *out, const struct run_summary *run);

/* platform.c */
int platform_parse_cpu_list(const char *text, unsigned *count);
void platform_read_env(struct runtime_env *env);
void platform_read_cgroup_limits(struct runtime_env *env);

/* util.c */
uint64_t util_now_monotonic_ns(void);
double util_process_cpu_seconds(void);
void util_iso8601_now(char *buf, size_t len);
int util_parse_u32(const char *text, unsigned *out);
int util_parse_u64(const char *text, uint64_t *out);
void util_format_u64(uint64_t value, char *buf, size_t len);
void util_format_human_bytes(uint64_t bytes, char *buf, size_t len);
int util_mkdir_p(const char *path, unsigned mode);
int util_write_json_string(FILE *out, const char *text);

#endif /* FIXTURE_H */
