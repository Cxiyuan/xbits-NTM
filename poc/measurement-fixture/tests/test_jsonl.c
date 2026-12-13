#include "tests.h"

#include "../src/fixture.h"

#include <stdlib.h>

static void test_header(void)
{
    struct options opts;
    struct runtime_env env;
    char *text = NULL;
    size_t length = 0;
    FILE *stream;

    options_defaults(&opts);
    opts.mode = FIXTURE_MODE_RATE_LIMITED;
    snprintf(opts.iface, sizeof opts.iface, "ens160");
    opts.instances = 4;
    snprintf(opts.run_id, sizeof opts.run_id, "run-20240101");
    snprintf(opts.stats_path, sizeof opts.stats_path,
             "/var/lib/poc/evidence/run-20240101/fixture-stats.jsonl");

    memset(&env, 0, sizeof env);
    snprintf(env.cpuset, sizeof env.cpuset, "0-7");
    env.allowed_cpus = 8;
    snprintf(env.memory_limit, sizeof env.memory_limit, "16.00 GiB (17179869184 B)");
    snprintf(env.cpu_quota, sizeof env.cpu_quota, "8.00 cores (800000/100000 us)");
    snprintf(env.kernel, sizeof env.kernel, "Linux 6.8.0");
    snprintf(env.hostname, sizeof env.hostname, "nss");

    stream = open_memstream(&text, &length);
    CHECK(stream != NULL);
    jsonl_header(stream, &opts, &env, "2024-01-01T00:00:00.000Z");
    fclose(stream);
    CHECK(text != NULL);

    CHECK_EQ_U64(strncmp(text, "{\"type\":\"header\"", 15), 0);
    CHECK_STR_CONTAINS(text, "\"banner\":\"PoC measurement fixture, not the "
                             "entry\"");
    CHECK_STR_CONTAINS(text, "\"mode\":\"rate-limited\"");
    CHECK_STR_CONTAINS(text, "\"interface\":\"ens160\"");
    CHECK_STR_CONTAINS(text, "\"instances\":4");
    CHECK_STR_CONTAINS(text, "\"fanout_ids\":[1,2,3,4]");
    CHECK_STR_CONTAINS(text, "\"fanout_type\":\"PACKET_FANOUT_HASH\"");
    CHECK_STR_CONTAINS(text, "\"frame_size\":2048");
    CHECK_STR_CONTAINS(text, "\"block_size\":1048576");
    CHECK_STR_CONTAINS(text, "\"block_nr\":32");
    CHECK_STR_CONTAINS(text, "\"ring_bytes\":33554432");
    CHECK_STR_CONTAINS(text, "\"snaplen\":96");
    CHECK_STR_CONTAINS(text, "\"captured_frame_len\":60");
    CHECK_STR_CONTAINS(text, "\"fcs_included_frame_len\":64");
    CHECK_STR_CONTAINS(text, "\"wire_frame_len\":84");
    CHECK_STR_CONTAINS(text, "\"cpu_peak_window_ms\":100");
    CHECK_STR_CONTAINS(text, "\"rx_packets_semantics\":\"PACKET_STATISTICS");
    CHECK_STR_CONTAINS(text, "\"ring_drop_semantics\"");
    CHECK_STR_CONTAINS(text, "\"freeze_semantics\"");
    CHECK_STR_CONTAINS(text, "\"pps\":1488095");
    CHECK_STR_CONTAINS(text, "\"line_rate_gbps\":1.000");
    CHECK_STR_CONTAINS(text, "\"rate_basis\":\"target baseline at "
                             "wire_frame_len\"");
    CHECK_STR_CONTAINS(text, "\"cpuset\":\"0-7\"");
    CHECK_STR_CONTAINS(text, "\"allowed_cpus\":8");
    CHECK_STR_CONTAINS(text, "17179869184");
    CHECK_STR_CONTAINS(text, "800000");
    CHECK_STR_CONTAINS(text, "\"kernel\":\"Linux 6.8.0\"");
    CHECK_STR_CONTAINS(text, "\"hostname\":\"nss\"");
    CHECK_STR_CONTAINS(text, "\"commit\":\"");
    CHECK_STR_CONTAINS(text, "\"version\":\"");
    CHECK(text[strlen(text) - 1] == '\n');

    CHECK_ORDERED(text, "\"interface\"", "\"instances\"");
    CHECK_ORDERED(text, "\"instances\"", "\"fanout_ids\"");
    CHECK_ORDERED(text, "\"fanout_ids\"", "\"fanout_type\"");
    CHECK_ORDERED(text, "\"frame_size\"", "\"block_size\"");
    CHECK_ORDERED(text, "\"block_size\"", "\"block_nr\"");
    CHECK_ORDERED(text, "\"block_nr\"", "\"snaplen\"");
    CHECK_ORDERED(text, "\"snaplen\"", "\"captured_frame_len\"");
    CHECK_ORDERED(text, "\"captured_frame_len\"", "\"fcs_included_frame_len\"");
    CHECK_ORDERED(text, "\"fcs_included_frame_len\"", "\"wire_frame_len\"");
    CHECK_ORDERED(text, "\"wire_frame_len\"", "\"pps\"");
    CHECK_ORDERED(text, "\"pps\"", "\"line_rate_gbps\"");
    CHECK_ORDERED(text, "\"line_rate_gbps\"", "\"rate_basis\"");
    CHECK_ORDERED(text, "\"banner\"", "\"mode\"");
    CHECK_ORDERED(text, "\"mode\"", "\"run_id\"");
    CHECK_ORDERED(text, "\"cpuset\"", "\"memory_limit\"");
    CHECK_ORDERED(text, "\"memory_limit\"", "\"commit\"");
    CHECK_ORDERED(text, "\"commit\"", "\"version\"");
    free(text);
}

static void test_sample(void)
{
    struct options opts;
    struct interval_sample sample;
    struct instance_totals totals;
    char *text = NULL;
    size_t length = 0;
    FILE *stream;

    options_defaults(&opts);
    opts.mode = FIXTURE_MODE_RATE_LIMITED;
    snprintf(opts.run_id, sizeof opts.run_id, "run-1");
    stats_make_sample(&sample, 1488095, 89285700, 3, 1, 1488095,
                      1000000000ull);
    sample.cpu_seconds = 0.5;
    sample.cpu_cores = 0.5;
    sample.cpu_utilization = 0.0625;
    sample.cpu_saturated = true;
    memset(&totals, 0, sizeof totals);
    totals.rx_packets = 456;
    totals.delivered_packets = 452;
    totals.bytes = 18000;
    totals.tp_drops = 4;
    totals.freeze = 2;

    stream = open_memstream(&text, &length);
    CHECK(stream != NULL);
    jsonl_sample(stream, &opts, 2, 2, 1.5, &sample, &totals);
    fclose(stream);
    CHECK(text != NULL);

    CHECK_EQ_U64(strncmp(text, "{\"type\":\"sample\"", 15), 0);
    CHECK_STR_CONTAINS(text, "\"mode\":\"rate-limited\"");
    CHECK_STR_CONTAINS(text, "\"run_id\":\"run-1\"");
    CHECK_STR_CONTAINS(text, "\"elapsed_s\":1.500");
    CHECK_STR_CONTAINS(text, "\"instance\":2");
    CHECK_STR_CONTAINS(text, "\"fanout_id\":2");
    CHECK_STR_CONTAINS(text, "\"rx_packets\":1488095");
    CHECK_STR_CONTAINS(text, "\"delivered_packets\":1488092");
    CHECK_STR_CONTAINS(text, "\"bytes\":89285700");
    CHECK_STR_CONTAINS(text, "\"tp_drops\":3");
    CHECK_STR_CONTAINS(text, "\"tp_freeze_q_cnt\":1");
    CHECK_STR_CONTAINS(text, "\"frames_seen\":1488095");
    CHECK_STR_CONTAINS(text, "\"pps\":1488095");
    CHECK_STR_CONTAINS(text, "\"delivered_pps\":1488092");
    CHECK_STR_CONTAINS(text, "\"line_rate_gbps\":1.000");
    CHECK_STR_CONTAINS(text, "\"arrival_ratio\":1.0000");
    CHECK_STR_CONTAINS(text, "\"arrival_below_target\":false");
    CHECK_STR_CONTAINS(text, "\"sender_underfill\":false");
    CHECK_STR_CONTAINS(text, "\"ring_drop_detected\":true");
    CHECK_STR_CONTAINS(text, "\"rx_packets_includes_drops\":true");
    CHECK_STR_CONTAINS(text, "\"pps_includes_drops\":true");
    CHECK_STR_CONTAINS(text, "\"cpu_peak_cores\":");
    CHECK_STR_CONTAINS(text, "\"cpu_peak_window_ms\":100");
    CHECK_STR_CONTAINS(text, "\"cpu_saturated\":true");
    CHECK_STR_CONTAINS(text, "\"totals\":{\"rx_packets\":456,"
                             "\"delivered_packets\":452,\"bytes\":18000,");
    CHECK(text[strlen(text) - 1] == '\n');

    CHECK_ORDERED(text, "\"rx_packets\":1488095", "\"delivered_packets\":1488092");
    CHECK_ORDERED(text, "\"delivered_packets\":1488092", "\"bytes\":89285700");
    CHECK_ORDERED(text, "\"bytes\":89285700", "\"tp_drops\":3");
    CHECK_ORDERED(text, "\"tp_drops\":3", "\"tp_freeze_q_cnt\":1");
    CHECK_ORDERED(text, "\"tp_freeze_q_cnt\":1", "\"frames_seen\":1488095");
    CHECK_ORDERED(text, "\"frames_seen\":1488095", "\"pps\":1488095");
    CHECK_ORDERED(text, "\"pps\":1488095", "\"delivered_pps\":1488092");
    CHECK_ORDERED(text, "\"delivered_pps\":1488092", "\"line_rate_gbps\"");
    CHECK_ORDERED(text, "\"line_rate_gbps\"", "\"arrival_ratio\"");
    CHECK_ORDERED(text, "\"arrival_ratio\"", "\"arrival_below_target\"");
    CHECK_ORDERED(text, "\"arrival_below_target\"", "\"sender_underfill\"");
    CHECK_ORDERED(text, "\"sender_underfill\"", "\"ring_drop_detected\"");
    CHECK_ORDERED(text, "\"ring_drop_detected\"", "\"rx_packets_includes_drops\"");
    CHECK_ORDERED(text, "\"rx_packets_includes_drops\"", "\"pps_includes_drops\"");
    CHECK_ORDERED(text, "\"pps_includes_drops\"", "\"cpu_seconds\"");
    CHECK_ORDERED(text, "\"cpu_peak_cores\"", "\"cpu_saturated\"");
    CHECK_ORDERED(text, "\"cpu_saturated\"", "\"totals\"");
    free(text);

    stats_make_sample(&sample, 0, 0, 9, 0, 0, 1000000000ull);
    stream = open_memstream(&text, &length);
    CHECK(stream != NULL);
    jsonl_sample(stream, &opts, 1, 1, 1.0, &sample, &totals);
    fclose(stream);
    CHECK_STR_CONTAINS(text, "\"delivered_packets\":0");
    CHECK_STR_CONTAINS(text, "\"arrival_below_target\":true");
    CHECK_STR_CONTAINS(text, "\"sender_underfill\":true");
    CHECK_STR_CONTAINS(text, "\"ring_drop_detected\":true");
    free(text);
}

static void test_error_line(void)
{
    struct options opts;
    char *text = NULL;
    size_t length = 0;
    FILE *stream = open_memstream(&text, &length);
    CHECK(stream != NULL);
    options_defaults(&opts);
    opts.mode = FIXTURE_MODE_RATE_LIMITED;
    jsonl_error(stream, &opts, 2.25, "kernel-stats",
                "read failed: Invalid argument");
    fclose(stream);
    CHECK(text != NULL);
    CHECK_EQ_U64(strncmp(text, "{\"type\":\"error\"", 15), 0);
    CHECK_STR_CONTAINS(text, "\"mode\":\"rate-limited\"");
    CHECK_STR_CONTAINS(text, "\"elapsed_s\":2.250");
    CHECK_STR_CONTAINS(text, "\"component\":\"kernel-stats\"");
    CHECK_STR_CONTAINS(text, "read failed: Invalid argument");
    free(text);
}

void test_jsonl(void)
{
    test_header();
    test_sample();
    test_error_line();
}
