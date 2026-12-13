#include "fixture.h"

#include <string.h>

double report_line_cost_bytes(unsigned captured_frame_len)
{
    return (double)captured_frame_len +
           (double)FIXTURE_WIRE_OVERHEAD_BYTES;
}

double report_wire_gbps(uint64_t packets_per_second,
                        unsigned captured_frame_len)
{
    return (double)packets_per_second *
           report_line_cost_bytes(captured_frame_len) * 8.0 / 1e9;
}

double report_line_rate_fraction(uint64_t packets_per_second,
                                 unsigned captured_frame_len)
{
    double capacity = 1e9 / (report_line_cost_bytes(captured_frame_len) * 8.0);
    if (capacity <= 0.0) {
        return 0.0;
    }
    return (double)packets_per_second / capacity;
}

static double average_pps(const struct instance_summary *summary,
                          double elapsed_seconds)
{
    if (elapsed_seconds <= 0.0) {
        return 0.0;
    }
    return (double)summary->totals.rx_packets / elapsed_seconds;
}

static double list_average_pps(const struct instance_summary *list,
                               unsigned count, double elapsed_seconds)
{
    double total = 0.0;
    for (unsigned i = 0; i < count; i++) {
        total += average_pps(&list[i], elapsed_seconds);
    }
    return total;
}

static uint64_t list_drops(const struct instance_summary *list, unsigned count)
{
    uint64_t drops = 0;
    for (unsigned i = 0; i < count; i++) {
        drops += list[i].totals.tp_drops;
    }
    return drops;
}

static uint64_t list_freeze_events(const struct instance_summary *list,
                                   unsigned count)
{
    uint64_t freeze = 0;
    for (unsigned i = 0; i < count; i++) {
        freeze += list[i].totals.freeze;
    }
    return freeze;
}

/*
 * The two conclusions are deliberately kept apart. A run with one instance
 * answers (a); a run with four instances answers (b). Anything else is an
 * intermediate experiment and is reported as NOT RUN for both conclusions.
 *
 * Topspeed runs are reference-only by definition: they are never judged
 * against the 1 Gbps criterion.
 *
 * The order of the checks matters: neither CPU saturation nor an under-running
 * sender may be recorded as receive-path loss.
 */
enum fixture_verdict report_verdict(const struct run_summary *run,
                                    const struct instance_summary *list,
                                    unsigned count)
{
    double aggregate_pps;

    if (run == NULL || list == NULL || count == 0 ||
        run->elapsed_seconds <= 0.0) {
        return FIXTURE_VERDICT_NOT_RUN;
    }
    if (run->opts->mode == FIXTURE_MODE_TOPSPEED) {
        return FIXTURE_VERDICT_REFERENCE_ONLY;
    }
    if (!run->cpu_budget_matches_documented) {
        return FIXTURE_VERDICT_CPU_BUDGET;
    }
    if (run->cpu_saturated) {
        return FIXTURE_VERDICT_CPU_SATURATED;
    }
    aggregate_pps = list_average_pps(list, count, run->elapsed_seconds);
    if (aggregate_pps < 0.99 * ((double)FIXTURE_TARGET_PPS * (double)count)) {
        return FIXTURE_VERDICT_ARRIVAL_LOW;
    }
    if (list_drops(list, count) > 0) {
        return FIXTURE_VERDICT_DROPS;
    }
    return FIXTURE_VERDICT_PASS;
}

const char *report_verdict_text(enum fixture_verdict verdict, char *buf,
                                size_t len)
{
    const char *text;
    switch (verdict) {
    case FIXTURE_VERDICT_PASS:
        text = "PASS (zero drops at or above target arrival)";
        break;
    case FIXTURE_VERDICT_DROPS:
        text = "FAIL (receive-path drops observed)";
        break;
    case FIXTURE_VERDICT_CPU_SATURATED:
        text = "INCONCLUSIVE (fixture CPU saturated; drops are not attributed "
               "to the receive path)";
        break;
    case FIXTURE_VERDICT_CPU_BUDGET:
        text = "INCONCLUSIVE (allowed CPU budget differs from the documented "
               "8 cores)";
        break;
    case FIXTURE_VERDICT_ARRIVAL_LOW:
        text = "INCONCLUSIVE (arrival below target; sender under-run is not a "
               "drop verdict)";
        break;
    case FIXTURE_VERDICT_REFERENCE_ONLY:
        text = "REFERENCE ONLY (topspeed; not the 1 Gbps criterion)";
        break;
    case FIXTURE_VERDICT_NOT_RUN:
    default:
        text = "NOT RUN";
        break;
    }
    snprintf(buf, len, "%s", text);
    return buf;
}

static const char *yes_no(bool value)
{
    return value ? "yes" : "no";
}

static void print_instance_row(FILE *out, const struct instance_summary *summary,
                               double elapsed_seconds,
                               unsigned captured_frame_len)
{
    char packets[32];
    char delivered[32];
    char bytes[32];
    char drops[32];
    char freeze[32];
    char average[32];
    char peak[32];
    double average_pps_value = average_pps(summary, elapsed_seconds);

    util_format_u64(summary->totals.rx_packets, packets, sizeof packets);
    util_format_u64(summary->totals.delivered_packets, delivered,
                    sizeof delivered);
    util_format_u64(summary->totals.bytes, bytes, sizeof bytes);
    util_format_u64(summary->totals.tp_drops, drops, sizeof drops);
    util_format_u64(summary->totals.freeze, freeze, sizeof freeze);
    util_format_u64((uint64_t)average_pps_value, average, sizeof average);
    util_format_u64(summary->peak_pps, peak, sizeof peak);
    fprintf(out,
            "  %8u  %6d  %15s  %15s  %17s  %10s  %8s  %12s  %12s  %8.3f  %3u\n",
            summary->index, summary->fanout_id, packets, delivered, bytes,
            drops, freeze, average, peak,
            report_wire_gbps((uint64_t)average_pps_value,
                             captured_frame_len),
            summary->saturated_samples);
}

static void render_attribution(FILE *out, const struct run_summary *run,
                               double aggregate_pps, double target_pps,
                               uint64_t drops, uint64_t freeze_events)
{
    bool sender_underfill = aggregate_pps < 0.99 * target_pps;
    fprintf(out, "  attribution:\n");
    fprintf(out, "    cpu_saturated:        %s\n",
            yes_no(run->cpu_saturated));
    fprintf(out,
            "    ring_drop_detected:   %s (tp_drops=%llu dropped packets; "
            "already inside rx_packets)\n",
            yes_no(drops > 0), (unsigned long long)drops);
    fprintf(out,
            "    freeze_events:        %llu (tp_freeze_q_cnt events; "
            "frozen-queue packet/byte counts are not exposed by the kernel "
            "and are not added to drops)\n",
            (unsigned long long)freeze_events);
    fprintf(out,
            "    sender_underfill:     %s (observed %.0f pps vs target %.0f; "
            "arrival_ratio=%.4f; pps includes drops)\n",
            yes_no(sender_underfill), aggregate_pps, target_pps,
            target_pps > 0.0 ? aggregate_pps / target_pps : 0.0);
    fprintf(out,
            "    note: the fixture is receive-only. N_sent comes from the "
            "sender log; compare\n    N_sent with rx_packets, never with "
            "rx_packets + tp_drops.\n");
}

static void render_scenario(FILE *out, const struct run_summary *run,
                            const char *label, unsigned required,
                            const char *description)
{
    char verdict_buffer[512];
    char value[32];
    double aggregate_pps;
    double target_pps;
    uint64_t drops;
    uint64_t freeze_events;
    enum fixture_verdict verdict;
    char verdict_copy[768];

    fprintf(out, "\n%s\n", label);
    fprintf(out, "  %s\n", description);
    fprintf(out, "  mode: %s\n", options_mode_name(run->opts->mode));
    if (run->opts->instances != required) {
        fprintf(out,
                "  NOT RUN: this run used --instances %u; scenario requires "
                "--instances %u.\n",
                run->opts->instances, required);
        return;
    }

    fprintf(out,
            "  %8s  %6s  %15s  %15s  %17s  %10s  %8s  %12s  %12s  %8s  %3s\n",
            "instance", "fanout", "rx_packets", "delivered", "bytes",
            "tp_drops", "freeze_ev", "avg_pps", "peak_pps", "avg_Gbps", "sat");
    for (unsigned i = 0; i < required; i++) {
        print_instance_row(out, &run->instances[i], run->elapsed_seconds,
                           run->opts->captured_frame_len);
    }

    verdict = report_verdict(run, run->instances, required);
    aggregate_pps = list_average_pps(run->instances, required,
                                     run->elapsed_seconds);
    drops = list_drops(run->instances, required);
    freeze_events = list_freeze_events(run->instances, required);
    target_pps = (double)FIXTURE_TARGET_PPS * (double)required;
    report_verdict_text(verdict, verdict_buffer, sizeof verdict_buffer);
    if (verdict == FIXTURE_VERDICT_ARRIVAL_LOW ||
        verdict == FIXTURE_VERDICT_CPU_SATURATED ||
        verdict == FIXTURE_VERDICT_CPU_BUDGET ||
        verdict == FIXTURE_VERDICT_REFERENCE_ONLY) {
        snprintf(verdict_copy, sizeof verdict_copy,
                 "%s [observed tp_drops=%llu, tp_freeze_q_cnt=%llu]", verdict_buffer,
                 (unsigned long long)drops,
                 (unsigned long long)freeze_events);
    } else {
        snprintf(verdict_copy, sizeof verdict_copy, "%s", verdict_buffer);
    }

    util_format_u64((uint64_t)aggregate_pps, value, sizeof value);
    fprintf(out,
            "  aggregate avg_pps: %s (%u instance%s, each full stream)\n",
            value, required, required == 1 ? "" : "s");
    fprintf(out,
            "  aggregate avg line_rate_gbps at %u B/frame: %.3f Gbps\n",
            run->opts->captured_frame_len + FIXTURE_WIRE_OVERHEAD_BYTES,
            report_wire_gbps((uint64_t)aggregate_pps,
                             run->opts->captured_frame_len));
    util_format_u64(run->peak_total_pps, value, sizeof value);
    fprintf(out, "  aggregate peak_pps (max interval total): %s\n", value);
    util_format_u64((uint64_t)target_pps, value, sizeof value);
    fprintf(out,
            "  target per instance: 1,488,095 pps at 84 B/frame "
            "(aggregate %s)\n",
            value);
    render_attribution(out, run, aggregate_pps, target_pps, drops,
                       freeze_events);
    fprintf(out, "  verdict (%s): %s\n", options_mode_name(run->opts->mode),
            verdict_copy);
}

static void render_frame_accounting(FILE *out, const struct run_summary *run)
{
    const struct options *opts = run->opts;
    double aggregate_pps = list_average_pps(run->instances, run->instance_count,
                                            run->elapsed_seconds);
    double line_rate = report_wire_gbps((uint64_t)aggregate_pps,
                                        opts->captured_frame_len);
    double criterion = report_wire_gbps((uint64_t)aggregate_pps, 60);
    double b64 = report_wire_gbps((uint64_t)FIXTURE_TARGET_PPS, 64);
    char value[32];

    fprintf(out, "\nFrame length and wire-rate accounting\n");
    fprintf(out, "  captured_frame_len (pcap, FCS excluded): %u B\n",
            opts->captured_frame_len);
    fprintf(out,
            "  FCS-included Ethernet frame (no preamble/IFG): %u B\n",
            opts->captured_frame_len + FIXTURE_FCS_BYTES);
    fprintf(out,
            "  wire_frame_len (per-frame line cost: 8 B preamble+SFD + "
            "12 B IFG + 4 B FCS): %u B\n",
            opts->captured_frame_len + FIXTURE_WIRE_OVERHEAD_BYTES);
    fprintf(out, "  1 Gbps target: 1,488,095 frames/s = 1e9 / (84 * 8)\n");
    util_format_u64((uint64_t)aggregate_pps, value, sizeof value);
    fprintf(out, "  actual aggregate pps this run:              %s\n", value);
    fprintf(out, "  actual line_rate_gbps at %u B/frame:        %.3f Gbps\n",
            opts->captured_frame_len + FIXTURE_WIRE_OVERHEAD_BYTES,
            line_rate);
    fprintf(out,
            "  wire rate at 84 B/frame (the 1 Gbps criterion): %.3f Gbps "
            "(%.1f%% of 1 Gbps)\n",
            criterion,
            report_line_rate_fraction((uint64_t)aggregate_pps, 60) * 100.0);
    if (opts->captured_frame_len != 60u) {
        fprintf(out,
                "  NOTE: this run captured %u B, so its configured line rate "
                "uses %u B/frame;\n  the 84 B figure above is the standard "
                "60 B-pcap criterion for reference.\n",
                opts->captured_frame_len,
                opts->captured_frame_len + FIXTURE_WIRE_OVERHEAD_BYTES);
    }
    fprintf(out,
            "  b64.pcap stress item (64 B captured -> 88 B line cost):\n"
            "    replaying 1,488,095 pps = %.3f Gbps. This is extra stress, "
            "not the 1 Gbps\n    line-rate criterion and is reported "
            "separately.\n",
            b64);
    fprintf(out,
            "  bytes are sums of tp_len (the kernel strips FCS on receive); "
            "line rate is\n  computed from the configured frame length, not "
            "from bytes.\n");
}

static void render_resources(FILE *out, const struct run_summary *run)
{
    const struct runtime_env *env = run->env;
    fprintf(out, "\nResource budget (fixture never enforces or relaxes it)\n");
    fprintf(out, "  cpuset:                       %s (%u allowed CPUs)\n",
            env->cpuset, env->allowed_cpus);
    fprintf(out, "  documented CPU budget:        %u CPUs\n",
            FIXTURE_DOCUMENTED_CPU_BUDGET);
    fprintf(out, "  cgroup memory limit:          %s; MemoryMax=16G applies from "
                 "the launcher\n", env->memory_limit);
    fprintf(out, "  cgroup CPU quota:             %s; CPUQuota=800%% applies "
                 "from the launcher\n", env->cpu_quota);
    fprintf(out, "  budget used for saturation:   %.2f cores\n",
            run->cpu_budget_cores);
    fprintf(out,
            "  peak process CPU:             %.2f cores (%.1f%% of budget) "
            "over %u ms windows\n",
            run->peak_cpu_cores, run->peak_cpu_utilization * 100.0,
            run->cpu_peak_window_ms);
    fprintf(out, "  CPU budget matches documented 8 cores: %s\n",
            run->cpu_budget_matches_documented ? "yes" : "no");
    fprintf(out, "  fixture CPU saturated:        %s\n",
            run->cpu_saturated ? "yes - fixture CPU saturated" : "no");
    if (run->cpu_saturated) {
        fprintf(out,
                "  The fixture consumed at least %u%% of its CPU budget; this "
                "run cannot\n  attribute drops to the receive path.\n",
                (unsigned)FIXTURE_SATURATION_PERCENT);
    }
}

void report_render(FILE *out, const struct run_summary *run)
{
    const struct options *opts = run->opts;
    char started[32];

    fprintf(out, "\n%s\n", FIXTURE_BANNER);
    util_iso8601_now(started, sizeof started);
    fprintf(out, "mode: %s (%s)\n", options_mode_name(opts->mode),
            opts->mode == FIXTURE_MODE_TOPSPEED
                ? "upper-bound reference, not the 1 Gbps criterion"
                : "criterion run");
    fprintf(out, "run id: %s\n", opts->run_id);
    fprintf(out, "interface: %s, instances: %u, fanout type: "
                 "PACKET_FANOUT_HASH, fanout ids:",
            opts->iface, opts->instances);
    for (unsigned i = 0; i < opts->instances; i++) {
        fprintf(out, " %d", options_fanout_id(i));
    }
    fprintf(out,
            "\ncaptured_frame_len: %u B, wire_frame_len: %u B, "
            "target_pps: 1,488,095, target_line_rate_gbps: %.3f\n",
            opts->captured_frame_len,
            opts->captured_frame_len + FIXTURE_WIRE_OVERHEAD_BYTES,
            report_wire_gbps(FIXTURE_TARGET_PPS, opts->captured_frame_len));
    fprintf(out, "interval: %u ms, samples: %u, elapsed: %.3f s\n",
            opts->interval_ms, run->sample_count, run->elapsed_seconds);
    fprintf(out, "stats file: %s\n", opts->stats_path);
    fprintf(out, "collector timestamp (this summary): %s\n", started);

    render_scenario(out, run,
                    "Scenario (a): one instance receives the full "
                    "1,488,095 pps stream",
                    1,
                    "Question: with one socket and fanout group 1 receiving "
                    "everything, is the ring drop-free inside the 8-CPU "
                    "budget?");
    render_scenario(out, run,
                    "Scenario (b): four instances each receive the full "
                    "1,488,095 pps stream",
                    4,
                    "Question: with four independent sockets in fanout "
                    "groups 1-4 each receiving everything (about 5.95 Mpps "
                    "total), is the ring drop-free inside the 8-CPU "
                    "budget?");
    if (opts->instances != 1u && opts->instances != 4u) {
        fprintf(out,
                "\nNote: --instances %u is an intermediate run. Conclusions "
                "(a) and (b) require 1 and 4 instances respectively and were "
                "not produced.\n",
                opts->instances);
    }

    render_frame_accounting(out, run);
    render_resources(out, run);

    fprintf(out,
            "\nInterpretation\n"
            "  - mode is written to the JSONL header and every sample line. "
            "rate-limited\n    runs are the criterion; topspeed runs are "
            "reference-only.\n"
            "  - rx_packets is tp_packets and includes tp_drops; "
            "delivered_packets\n    is rx_packets - tp_drops; pps includes "
            "drops while delivered_pps excludes them.\n"
            "  - Three attributions are separate fields: cpu_saturated, "
            "ring_drop_detected\n    (tp_drops only), freeze_events "
            "(tp_freeze_q_cnt only), and "
            "sender_underfill (observed pps\n    below target; N_sent is in "
            "the sender log).\n"
            "  - tp_drops growth with no packet growth is how a ring overflow "
            "appears;\n    TPACKET_V3 has no separate overflow counter. Both "
            "are reported.\n"
            "  - Every PACKET_STATISTICS read resets the kernel counters; all "
            "three u32\n    values are added to the running totals on every "
            "successful read.\n"
            "  - A per-second bytes value can straddle one block-retire window "
            "because\n    frames are drained in the same tick that reads "
            "counters; cumulative\n    bytes is the authoritative sum.\n"
            "  - The JSONL file is the timing channel. There is no HTTP or "
            "metrics port.\n"
            "  - A sender that cannot reach the target rate makes a "
            "rate-limited verdict\n    INCONCLUSIVE, never a drop verdict.\n");
}
