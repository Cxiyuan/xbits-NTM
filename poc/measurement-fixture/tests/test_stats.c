#include "tests.h"

#include "../src/fixture.h"

#include <stdlib.h>

static void test_parse_statistics(void)
{
    unsigned char raw[12] = {
        0x01, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x00,
    };
    struct packet_stats stats;

    CHECK_EQ_U64(stats_parse_packet_stats(raw, sizeof raw, &stats), 0);
    CHECK_EQ_U64(stats.tp_packets, 1);
    CHECK_EQ_U64(stats.tp_drops, 2);
    CHECK_EQ_U64(stats.tp_freeze_q_cnt, 3);

    unsigned char max_raw[12] = {
        0xff, 0xff, 0xff, 0xff,
        0xfe, 0xff, 0xff, 0xff,
        0xfd, 0xff, 0xff, 0xff,
    };
    CHECK_EQ_U64(stats_parse_packet_stats(max_raw, sizeof max_raw, &stats), 0);
    CHECK_EQ_U64(stats.tp_packets, 0xffffffffu);
    CHECK_EQ_U64(stats.tp_drops, 0xfffffffeu);
    CHECK_EQ_U64(stats.tp_freeze_q_cnt, 0xfffffffdu);
}

static void test_reject_wrong_length(void)
{
    unsigned char raw[16] = {0};
    struct packet_stats stats;
    CHECK(stats_parse_packet_stats(raw, 8, &stats) != 0);
    CHECK(stats_parse_packet_stats(raw, 12, &stats) == 0);
    CHECK(stats_parse_packet_stats(raw, 16, &stats) != 0);
    CHECK(stats_parse_packet_stats(raw, 0, &stats) != 0);
    CHECK(stats_parse_packet_stats(NULL, 12, &stats) != 0);
    CHECK(stats_parse_packet_stats(raw, 12, NULL) != 0);
}

static void test_pps(void)
{
    CHECK_EQ_U64(stats_pps(1488095, 1000000000ull), 1488095);
    CHECK_EQ_U64(stats_pps(500000, 500000000ull), 1000000);
    CHECK_EQ_U64(stats_pps(0, 1000000000ull), 0);
    CHECK_EQ_U64(stats_pps(1000, 0), 0);
    CHECK_EQ_U64(stats_pps(1, 1000000000ull), 1);
}

static void test_sample_and_totals(void)
{
    struct interval_sample sample;
    struct instance_totals totals;

    memset(&totals, 0, sizeof totals);
    stats_make_sample(&sample, 100, 6000, 3, 1, 90, 1000000000ull);
    CHECK_NEAR(sample.seconds, 1.0, 1e-9);
    CHECK_NEAR(sample.pps, 100.0, 1e-9);
    CHECK_EQ_U64(sample.delivered_packets, 97);
    CHECK_NEAR(sample.delivered_pps, 97.0, 1e-9);
    CHECK_EQ_U64(sample.cpu_saturated, 0);

    stats_totals_add(&totals, &sample);
    CHECK_EQ_U64(totals.rx_packets, 100);
    CHECK_EQ_U64(totals.delivered_packets, 97);
    CHECK_EQ_U64(totals.bytes, 6000);
    CHECK_EQ_U64(totals.tp_drops, 3);
    CHECK_EQ_U64(totals.freeze, 1);

    /* The kernel resets counters on every read; deltas must be accumulated. */
    stats_make_sample(&sample, 200, 12000, 0, 0, 200, 1000000000ull);
    stats_totals_add(&totals, &sample);
    CHECK_EQ_U64(totals.rx_packets, 300);
    CHECK_EQ_U64(totals.delivered_packets, 297);
    CHECK_EQ_U64(totals.bytes, 18000);
    CHECK_EQ_U64(totals.tp_drops, 3);
    CHECK_EQ_U64(totals.freeze, 1);

    stats_make_sample(&sample, 0, 0, 7, 0, 0, 1000000000ull);
    CHECK_EQ_U64(sample.delivered_packets, 0);
    stats_totals_add(&totals, &sample);
    CHECK_EQ_U64(totals.tp_drops, 10);
    CHECK_EQ_U64(totals.delivered_packets, 297);

    /* Drops are a subset of tp_packets, not an extra bucket. */
    stats_make_sample(&sample, 5, 300, 9, 0, 5, 1000000000ull);
    CHECK_EQ_U64(sample.delivered_packets, 0);
    CHECK_EQ_U64(sample.drops, 9);

    /* A partial window still yields a rate. */
    stats_make_sample(&sample, 50, 3000, 0, 0, 50, 500000000ull);
    CHECK_NEAR(sample.pps, 100.0, 1e-9);
    CHECK_NEAR(sample.seconds, 0.5, 1e-9);
}

void test_stats(void)
{
    test_parse_statistics();
    test_reject_wrong_length();
    test_pps();
    test_sample_and_totals();
}
