#include "fixture.h"

static void write_string_field(FILE *out, const char *name, const char *value)
{
    fprintf(out, ",\"%s\":", name);
    if (util_write_json_string(out, value) != 0) {
        fputs("\"\"", out);
    }
}

static void write_u64_field(FILE *out, const char *name, uint64_t value)
{
    fprintf(out, ",\"%s\":%llu", name, (unsigned long long)value);
}

static void write_bool_field(FILE *out, const char *name, bool value)
{
    fprintf(out, ",\"%s\":%s", name, value ? "true" : "false");
}

static void write_double_field(FILE *out, const char *name, double value,
                               int precision)
{
    fprintf(out, ",\"%s\":%.*f", name, precision, value);
}

/*
 * The header is written once and records the actual configuration, not the
 * requested one. The first field is always "type":"header" and the field order
 * is fixed so operators and tests can read it without a parser dependency.
 */
void jsonl_header(FILE *out, const struct options *opts,
                  const struct runtime_env *env, const char *started_at)
{
    fprintf(out, "{\"type\":\"header\"");
    write_string_field(out, "schema", FIXTURE_SCHEMA);
    write_string_field(out, "banner", FIXTURE_BANNER);
    write_string_field(out, "mode", options_mode_name(opts->mode));
    write_string_field(out, "run_id", opts->run_id);
    write_string_field(out, "started_at", started_at);
    write_string_field(out, "interface", opts->iface);
    write_u64_field(out, "instances", opts->instances);
    fprintf(out, ",\"fanout_ids\":[");
    for (unsigned i = 0; i < opts->instances; i++) {
        fprintf(out, "%s%d", i == 0 ? "" : ",", options_fanout_id(i));
    }
    fprintf(out, "]");
    write_string_field(out, "fanout_type", "PACKET_FANOUT_HASH");
    write_u64_field(out, "frame_size", opts->frame_size);
    write_u64_field(out, "block_size", opts->block_size);
    write_u64_field(out, "block_nr", opts->block_nr);
    write_u64_field(out, "ring_bytes",
                    (uint64_t)opts->block_size * opts->block_nr);
    write_u64_field(out, "snaplen", opts->snaplen);
    write_u64_field(out, "block_timeout_ms", opts->block_timeout_ms);
    write_u64_field(out, "interval_ms", opts->interval_ms);
    write_u64_field(out, "captured_frame_len", opts->captured_frame_len);
    write_u64_field(out, "fcs_included_frame_len",
                    opts->captured_frame_len + FIXTURE_FCS_BYTES);
    write_u64_field(out, "wire_frame_len",
                    opts->captured_frame_len + FIXTURE_WIRE_OVERHEAD_BYTES);
    write_u64_field(out, "pps", FIXTURE_TARGET_PPS);
    write_double_field(out, "line_rate_gbps",
                       report_wire_gbps(FIXTURE_TARGET_PPS,
                                        opts->captured_frame_len),
                       3);
    write_string_field(out, "rate_basis",
                       "target baseline at wire_frame_len");
    write_u64_field(out, "documented_cpu_budget", FIXTURE_DOCUMENTED_CPU_BUDGET);
    write_string_field(out, "cpuset", env->cpuset);
    write_u64_field(out, "allowed_cpus", env->allowed_cpus);
    write_string_field(out, "memory_limit", env->memory_limit);
    write_string_field(out, "cpu_quota", env->cpu_quota);
    write_string_field(out, "kernel", env->kernel);
    write_string_field(out, "hostname", env->hostname);
    write_string_field(out, "commit", FIXTURE_COMMIT);
    write_string_field(out, "version", FIXTURE_VERSION);
    fprintf(out, "}\n");
}

void jsonl_sample(FILE *out, const struct options *opts, unsigned instance_index,
                  int fanout_id, double elapsed_seconds,
                  const struct interval_sample *sample,
                  const struct instance_totals *totals)
{
    fprintf(out, "{\"type\":\"sample\"");
    write_string_field(out, "mode", options_mode_name(opts->mode));
    write_string_field(out, "run_id", opts->run_id);
    fprintf(out, ",\"elapsed_s\":%.3f", elapsed_seconds);
    write_u64_field(out, "interval_ms", opts->interval_ms);
    write_u64_field(out, "instance", instance_index);
    fprintf(out, ",\"fanout_id\":%d", fanout_id);
    write_u64_field(out, "rx_packets", sample->packets);
    write_u64_field(out, "bytes", sample->bytes);
    write_u64_field(out, "tp_drops", sample->drops);
    write_u64_field(out, "tp_freeze_q_cnt", sample->freeze);
    write_u64_field(out, "frames_seen", sample->frames_seen);
    fprintf(out, ",\"pps\":%llu", (unsigned long long)(uint64_t)sample->pps);
    write_double_field(out, "line_rate_gbps",
                       report_wire_gbps((uint64_t)sample->pps,
                                        opts->captured_frame_len),
                       3);
    write_double_field(out, "arrival_ratio",
                       (double)sample->pps / (double)FIXTURE_TARGET_PPS, 4);
    write_bool_field(out, "arrival_below_target",
                     sample->pps <
                         0.99 * (double)FIXTURE_TARGET_PPS);
    write_bool_field(out, "sender_underfill",
                     sample->pps <
                         0.99 * (double)FIXTURE_TARGET_PPS);
    write_bool_field(out, "ring_drop_detected",
                     sample->drops > 0 || sample->freeze > 0);
    fprintf(out, ",\"cpu_seconds\":%.6f", sample->cpu_seconds);
    fprintf(out, ",\"cpu_cores\":%.3f", sample->cpu_cores);
    fprintf(out, ",\"cpu_utilization\":%.4f", sample->cpu_utilization);
    write_bool_field(out, "cpu_saturated", sample->cpu_saturated);
    write_bool_field(out, "ring_overflow", sample->ring_overflow);
    fprintf(out, ",\"totals\":{\"rx_packets\":%llu,\"bytes\":%llu,"
                 "\"tp_drops\":%llu,\"tp_freeze_q_cnt\":%llu}",
            (unsigned long long)totals->rx_packets,
            (unsigned long long)totals->bytes,
            (unsigned long long)totals->tp_drops,
            (unsigned long long)totals->freeze);
    fprintf(out, "}\n");
}

void jsonl_error(FILE *out, const struct options *opts,
                 double elapsed_seconds, const char *component,
                 const char *message)
{
    fprintf(out, "{\"type\":\"error\"");
    write_string_field(out, "mode", options_mode_name(opts->mode));
    fprintf(out, ",\"elapsed_s\":%.3f", elapsed_seconds);
    write_string_field(out, "component", component);
    write_string_field(out, "message", message);
    fprintf(out, "}\n");
}
