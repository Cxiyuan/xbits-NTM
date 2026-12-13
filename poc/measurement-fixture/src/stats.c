#include "fixture.h"

#include <string.h>

/*
 * The kernel returns exactly three u32 values for PACKET_STATISTICS on a
 * TPACKET_V3 socket: packets that entered the ring, packets dropped, and the
 * number of times TPACKET_V3 froze a queue. There is no separate "ring
 * overflow" counter; a ring overflow shows up as growth of tp_drops while the
 * packet counter stops growing.
 *
 * Reading this option resets the kernel counters. Callers must therefore add
 * every successful read into their running totals and must not read the option
 * for any other purpose.
 */
int stats_parse_packet_stats(const void *buf, size_t len,
                             struct packet_stats *out)
{
    if (buf == NULL || out == NULL || len != 3u * sizeof(uint32_t)) {
        return -1;
    }
    memcpy(&out->tp_packets, (const unsigned char *)buf + 0,
           sizeof out->tp_packets);
    memcpy(&out->tp_drops, (const unsigned char *)buf + sizeof(uint32_t),
           sizeof out->tp_drops);
    memcpy(&out->tp_freeze_q_cnt,
           (const unsigned char *)buf + 2u * sizeof(uint32_t),
           sizeof out->tp_freeze_q_cnt);
    return 0;
}

uint64_t stats_pps(uint64_t packets, uint64_t window_ns)
{
    if (window_ns == 0) {
        return 0;
    }
    return (uint64_t)(((double)packets * 1e9) / (double)window_ns);
}

void stats_make_sample(struct interval_sample *sample, uint64_t packets,
                       uint64_t bytes, uint64_t drops, uint64_t freeze,
                       uint64_t frames_seen, uint64_t window_ns)
{
    memset(sample, 0, sizeof *sample);
    sample->packets = packets;
    sample->delivered_packets =
        packets >= drops ? packets - drops : 0;
    sample->bytes = bytes;
    sample->drops = drops;
    sample->freeze = freeze;
    sample->frames_seen = frames_seen;
    sample->seconds = (double)window_ns / 1e9;
    sample->pps = (double)stats_pps(packets, window_ns);
    sample->delivered_pps =
        (double)stats_pps(sample->delivered_packets, window_ns);
    sample->cpu_utilization = 0.0;
    sample->cpu_peak_utilization = 0.0;
    sample->cpu_saturated = false;
}

void stats_totals_add(struct instance_totals *totals,
                      const struct interval_sample *sample)
{
    totals->rx_packets += sample->packets;
    totals->delivered_packets += sample->delivered_packets;
    totals->bytes += sample->bytes;
    totals->tp_drops += sample->drops;
    totals->freeze += sample->freeze;
}
