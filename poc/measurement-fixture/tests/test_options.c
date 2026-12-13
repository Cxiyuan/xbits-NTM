#include "tests.h"

#include "../src/fixture.h"

#include <stdlib.h>

#define ARGC(array) ((int)(sizeof(array) / sizeof((array)[0])))

static void test_defaults(void)
{
    struct options opts;
    options_defaults(&opts);
    CHECK_EQ_U64(opts.instances, 1);
    CHECK_EQ_U64(opts.frame_size, FIXTURE_DEFAULT_FRAME_SIZE);
    CHECK_EQ_U64(opts.block_size, FIXTURE_DEFAULT_BLOCK_SIZE);
    CHECK_EQ_U64(opts.block_nr, FIXTURE_DEFAULT_BLOCK_NR);
    CHECK_EQ_U64(opts.snaplen, FIXTURE_DEFAULT_SNAPLEN);
    CHECK_EQ_U64(opts.mode, FIXTURE_MODE_UNSET);
    CHECK_EQ_U64(opts.captured_frame_len,
                 FIXTURE_DEFAULT_CAPTURED_FRAME_LEN);
    CHECK_EQ_U64(opts.interval_ms, FIXTURE_DEFAULT_INTERVAL_MS);
    CHECK_EQ_U64(opts.block_timeout_ms, FIXTURE_DEFAULT_BLOCK_TIMEOUT_MS);
    CHECK_EQ_U64(opts.cpu_window_ms, FIXTURE_DEFAULT_CPU_WINDOW_MS);
    CHECK_EQ_U64(opts.duration_sec, 0);
    CHECK(opts.iface[0] == '\0');
    CHECK(opts.run_id[0] == '\0');
    CHECK(opts.stats_path[0] == '\0');
}

static void test_required_iface(void)
{
    char *argv[] = {"fixture"};
    struct options opts;
    char error[256];
    int result = options_parse(ARGC(argv), argv, &opts, error, sizeof error);
    CHECK(result == -1);
    CHECK_STR_CONTAINS(error, "--iface");
}

static void test_full_command_line(void)
{
    char *argv[] = {
        "fixture",
        "--iface",
        "eth7",
        "--mode",
        "rate-limited",
        "--instances",
        "4",
        "--frame-size",
        "4096",
        "--block-size",
        "2097152",
        "--block-nr",
        "8",
        "--snaplen",
        "128",
        "--captured-frame-len",
        "64",
        "--interval-ms",
        "500",
        "--block-timeout-ms",
        "50",
        "--cpu-window-ms",
        "50",
        "--duration",
        "10",
        "--run-id",
        "nss-run-1",
        "--stats-path",
        "/tmp/fixture/sample.jsonl",
    };
    struct options opts;
    char error[256] = {0};
    int result = options_parse(ARGC(argv), argv, &opts, error, sizeof error);
    CHECK_EQ_U64(result, 0);
    CHECK(strcmp(opts.iface, "eth7") == 0);
    CHECK_EQ_U64(opts.instances, 4);
    CHECK_EQ_U64(opts.frame_size, 4096);
    CHECK_EQ_U64(opts.block_size, 2097152);
    CHECK_EQ_U64(opts.block_nr, 8);
    CHECK_EQ_U64(opts.snaplen, 128);
    CHECK_EQ_U64(opts.captured_frame_len, 64);
    CHECK_EQ_U64(opts.mode, FIXTURE_MODE_RATE_LIMITED);
    CHECK_EQ_U64(opts.interval_ms, 500);
    CHECK_EQ_U64(opts.block_timeout_ms, 50);
    CHECK_EQ_U64(opts.cpu_window_ms, 50);
    CHECK_EQ_U64(opts.duration_sec, 10);
    CHECK(strcmp(opts.run_id, "nss-run-1") == 0);
    CHECK(strcmp(opts.stats_path, "/tmp/fixture/sample.jsonl") == 0);
    CHECK_EQ_U64(options_fanout_id(0), 1);
    CHECK_EQ_U64(options_fanout_id(1), 2);
    CHECK_EQ_U64(options_fanout_id(2), 3);
    CHECK_EQ_U64(options_fanout_id(3), 4);
}

static void test_topspeed_mode(void)
{
    char *argv[] = {"fixture", "--iface", "eth0", "--mode", "topspeed"};
    struct options opts;
    char error[256] = {0};
    CHECK_EQ_U64(options_parse(ARGC(argv), argv, &opts, error, sizeof error), 0);
    CHECK_EQ_U64(opts.mode, FIXTURE_MODE_TOPSPEED);
    CHECK(strcmp(options_mode_name(opts.mode), "topspeed") == 0);
    CHECK(strcmp(options_mode_name(FIXTURE_MODE_RATE_LIMITED),
                 "rate-limited") == 0);

    char *alias[] = {"fixture", "--iface", "eth0", "--rate-limit"};
    CHECK_EQ_U64(options_parse(ARGC(alias), alias, &opts, error, sizeof error), 0);
    CHECK_EQ_U64(opts.mode, FIXTURE_MODE_RATE_LIMITED);
}

static void test_equals_form(void)
{
    char *argv[] = {"fixture", "--iface=eth0", "--instances=2",
                    "--mode=rate-limited", "--captured-frame-len=60"};
    struct options opts;
    char error[256] = {0};
    CHECK_EQ_U64(options_parse(ARGC(argv), argv, &opts, error, sizeof error), 0);
    CHECK(strcmp(opts.iface, "eth0") == 0);
    CHECK_EQ_U64(opts.instances, 2);
    CHECK_EQ_U64(opts.captured_frame_len, 60);
}

static void test_default_run_id_and_path(void)
{
    char *argv[] = {"fixture", "--iface", "eth0", "--rate-limit"};
    struct options opts;
    char error[256] = {0};
    CHECK_EQ_U64(options_parse(ARGC(argv), argv, &opts, error, sizeof error), 0);
    CHECK(opts.run_id[0] != '\0');
    CHECK_STR_CONTAINS(opts.stats_path, "/var/lib/poc/evidence/");
    CHECK_STR_CONTAINS(opts.stats_path, opts.run_id);
    CHECK_STR_CONTAINS(opts.stats_path, "/fixture-stats.jsonl");
}

static void expect_rejected(char **argv, int argc, const char *needle)
{
    struct options opts;
    char error[256] = {0};
    int result = options_parse(argc, argv, &opts, error, sizeof error);
    CHECK(result == -1);
    CHECK_STR_CONTAINS(error, needle);
}

static void test_rejections(void)
{
    char *instances_zero[] = {"fixture", "--iface", "eth0", "--rate-limit", "--instances", "0"};
    char *instances_five[] = {"fixture", "--iface", "eth0", "--rate-limit", "--instances", "5"};
    char *bad_frame[] = {"fixture", "--iface", "eth0", "--rate-limit", "--frame-size", "3000"};
    char *bad_block[] = {"fixture", "--iface", "eth0", "--rate-limit", "--block-size", "10000"};
    char *small_block[] = {"fixture", "--iface", "eth0", "--rate-limit", "--block-size", "1024"};
    char *zero_blocks[] = {"fixture", "--iface", "eth0", "--rate-limit", "--block-nr", "0"};
    char *bad_interval[] = {"fixture", "--iface", "eth0", "--rate-limit", "--interval-ms", "20"};
    char *bad_cpu_window[] = {"fixture", "--iface", "eth0", "--rate-limit",
                              "--cpu-window-ms", "5"};
    char *bad_run[] = {"fixture", "--iface", "eth0", "--rate-limit", "--run-id", "a/b"};
    char *dot_run[] = {"fixture", "--iface", "eth0", "--rate-limit", "--run-id", ".."};
    char *long_iface[] = {"fixture", "--iface", "abcdefghijklmnop"};
    char *bad_option[] = {"fixture", "--iface", "eth0", "--rate-limit", "--metrics-port", "9000"};
    char *missing_value[] = {"fixture", "--iface"};
    char *huge_snap[] = {"fixture", "--iface", "eth0", "--rate-limit", "--snaplen", "65535"};
    char *bad_pcap[] = {"fixture", "--iface", "eth0", "--rate-limit", "--pcap-frame-len", "10000"};
    char *positional[] = {"fixture", "--iface", "eth0", "--rate-limit", "extra"};
    char *missing_mode[] = {"fixture", "--iface", "eth0"};
    char *bad_mode[] = {"fixture", "--iface", "eth0", "--mode", "fast"};
    char *conflicting_mode[] = {"fixture", "--iface", "eth0", "--mode",
                                "topspeed", "--rate-limit"};

    expect_rejected(instances_zero, ARGC(instances_zero), "instances");
    expect_rejected(instances_five, ARGC(instances_five), "instances");
    expect_rejected(bad_frame, ARGC(bad_frame), "power of two");
    expect_rejected(bad_block, ARGC(bad_block), "power of two");
    expect_rejected(small_block, ARGC(small_block), "block-size");
    expect_rejected(zero_blocks, ARGC(zero_blocks), "block-nr");
    expect_rejected(bad_interval, ARGC(bad_interval), "interval-ms");
    expect_rejected(bad_cpu_window, ARGC(bad_cpu_window), "cpu-window-ms");
    expect_rejected(bad_run, ARGC(bad_run), "run id");
    expect_rejected(dot_run, ARGC(dot_run), "run id");
    expect_rejected(long_iface, ARGC(long_iface), "interface name");
    expect_rejected(bad_option, ARGC(bad_option), "unknown option");
    expect_rejected(missing_value, ARGC(missing_value), "needs a value");
    expect_rejected(huge_snap, ARGC(huge_snap), "frame-size");
    expect_rejected(bad_pcap, ARGC(bad_pcap), "pcap-frame-len");
    expect_rejected(positional, ARGC(positional), "positional");
    expect_rejected(missing_mode, ARGC(missing_mode), "one of --rate-limit");
    expect_rejected(bad_mode, ARGC(bad_mode), "must be 'rate-limited'");
    expect_rejected(conflicting_mode, ARGC(conflicting_mode), "conflicts");
}

static void test_help_and_version(void)
{
    char *help[] = {"fixture", "--help"};
    char *version[] = {"fixture", "--version"};
    struct options opts;
    char error[256] = {0};
    char *text = NULL;
    size_t length = 0;
    FILE *stream;

    CHECK_EQ_U64(options_parse(ARGC(help), help, &opts, error, sizeof error), 1);
    CHECK_EQ_U64(options_parse(ARGC(version), version, &opts, error,
                               sizeof error),
                 2);

    stream = open_memstream(&text, &length);
    CHECK(stream != NULL);
    options_usage(stream, "measurement-fixture");
    fclose(stream);
    CHECK(text != NULL);
    CHECK_EQ_U64(strncmp(text, FIXTURE_BANNER, strlen(FIXTURE_BANNER)), 0);
    CHECK(text[strlen(FIXTURE_BANNER)] == '\n');
    CHECK_STR_CONTAINS(text, "--instances");
    CHECK_STR_CONTAINS(text, "--mode");
    CHECK_STR_CONTAINS(text, "rate-limited");
    CHECK_STR_CONTAINS(text, "topspeed");
    CHECK_STR_CONTAINS(text, "wire_frame_len");
    CHECK_STR_CONTAINS(text, "PACKET_FANOUT_HASH");
    CHECK_STR_CONTAINS(text, "no HTTP or metrics port");
    CHECK_STR_CONTAINS(text, "1,488,095");
    CHECK_STR_CONTAINS(text, "AllowedCPUs=0-7");
    CHECK_STR_CONTAINS(text, "not the capture entry point");
    free(text);
}

void test_options(void)
{
    test_defaults();
    test_required_iface();
    test_full_command_line();
    test_topspeed_mode();
    test_equals_form();
    test_default_run_id_and_path();
    test_rejections();
    test_help_and_version();
}
