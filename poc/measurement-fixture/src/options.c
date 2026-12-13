#include "fixture.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void set_error(char *err, size_t errlen, const char *fmt, ...)
{
    va_list args;
    if (err == NULL || errlen == 0) {
        return;
    }
    va_start(args, fmt);
    vsnprintf(err, errlen, fmt, args);
    va_end(args);
}

static bool is_power_of_two(unsigned value)
{
    return value != 0 && (value & (value - 1u)) == 0;
}

static bool valid_iface_name(const char *name)
{
    size_t len = strlen(name);
    if (len < FIXTURE_MIN_IFACE_LEN || len > FIXTURE_MAX_IFACE_LEN) {
        return false;
    }
    for (const unsigned char *cursor = (const unsigned char *)name;
         *cursor != '\0'; cursor++) {
        if (isspace(*cursor) || *cursor == '/' || *cursor == ':') {
            return false;
        }
    }
    return true;
}

static bool valid_run_id(const char *value)
{
    size_t len = strlen(value);
    if (len == 0 || len >= sizeof(((struct options *)0)->run_id)) {
        return false;
    }
    if (strcmp(value, ".") == 0 || strcmp(value, "..") == 0) {
        return false;
    }
    for (const unsigned char *cursor = (const unsigned char *)value;
         *cursor != '\0'; cursor++) {
        if (!isalnum(*cursor) && *cursor != '-' && *cursor != '_' &&
            *cursor != '.') {
            return false;
        }
    }
    return true;
}

static void default_run_id(char *out, size_t len)
{
    time_t now = time(NULL);
    struct tm tm_value;
    if (now == (time_t)-1 || gmtime_r(&now, &tm_value) == NULL ||
        strftime(out, len, "%Y%m%dT%H%M%SZ", &tm_value) == 0) {
        snprintf(out, len, "run-unknown");
    }
}

const char *options_mode_name(enum fixture_mode mode)
{
    switch (mode) {
    case FIXTURE_MODE_RATE_LIMITED:
        return "rate-limited";
    case FIXTURE_MODE_TOPSPEED:
        return "topspeed";
    case FIXTURE_MODE_UNSET:
    default:
        return "unset";
    }
}

void options_defaults(struct options *opts)
{
    memset(opts, 0, sizeof *opts);
    opts->mode = FIXTURE_MODE_UNSET;
    opts->instances = 1;
    opts->frame_size = FIXTURE_DEFAULT_FRAME_SIZE;
    opts->block_size = FIXTURE_DEFAULT_BLOCK_SIZE;
    opts->block_nr = FIXTURE_DEFAULT_BLOCK_NR;
    opts->snaplen = FIXTURE_DEFAULT_SNAPLEN;
    opts->captured_frame_len = FIXTURE_DEFAULT_CAPTURED_FRAME_LEN;
    opts->interval_ms = FIXTURE_DEFAULT_INTERVAL_MS;
    opts->block_timeout_ms = FIXTURE_DEFAULT_BLOCK_TIMEOUT_MS;
    opts->cpu_window_ms = FIXTURE_DEFAULT_CPU_WINDOW_MS;
    opts->duration_sec = 0;
}

int options_fanout_id(unsigned index_zero_based)
{
    return (int)index_zero_based + 1;
}

static int need_value(int argc, char **argv, int *index, const char *name,
                      const char *inline_value, const char **value, char *err,
                      size_t errlen)
{
    if (inline_value != NULL) {
        if (*inline_value == '\0') {
            set_error(err, errlen, "option %s needs a non-empty value", name);
            return -1;
        }
        *value = inline_value;
        return 0;
    }
    if (*index + 1 >= argc) {
        set_error(err, errlen, "option %s needs a value", name);
        return -1;
    }
    *index += 1;
    *value = argv[*index];
    return 0;
}

static int parse_unsigned_option(int argc, char **argv, int *index,
                                 const char *name, const char *inline_value,
                                 unsigned *target, unsigned minimum,
                                 unsigned maximum, char *err, size_t errlen)
{
    const char *value = NULL;
    unsigned parsed = 0;
    if (need_value(argc, argv, index, name, inline_value, &value, err, errlen) !=
        0) {
        return -1;
    }
    if (util_parse_u32(value, &parsed) != 0 || parsed < minimum ||
        parsed > maximum) {
        set_error(err, errlen, "option %s must be an integer in [%u, %u], got '%s'",
                  name, minimum, maximum, value);
        return -1;
    }
    *target = parsed;
    return 0;
}

int options_parse(int argc, char **argv, struct options *opts, char *err,
                  size_t errlen)
{
    bool iface_seen = false;
    bool run_id_seen = false;
    bool stats_path_seen = false;

    options_defaults(opts);
    if (err != NULL && errlen > 0) {
        err[0] = '\0';
    }

    for (int index = 1; index < argc; index++) {
        const char *arg = argv[index];
        const char *name = arg;
        const char *inline_value = NULL;
        char name_buffer[64];

        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            return 1;
        }
        if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            return 2;
        }
        if (arg[0] != '-') {
            set_error(err, errlen, "unexpected positional argument '%s'", arg);
            return -1;
        }

        const char *equals = strchr(arg, '=');
        if (equals != NULL) {
            size_t name_len = (size_t)(equals - arg);
            if (name_len + 1 > sizeof name_buffer) {
                set_error(err, errlen, "option name is too long");
                return -1;
            }
            memcpy(name_buffer, arg, name_len);
            name_buffer[name_len] = '\0';
            name = name_buffer;
            inline_value = equals + 1;
        }

        if (strcmp(name, "--mode") == 0) {
            const char *value = NULL;
            enum fixture_mode parsed_mode;
            if (need_value(argc, argv, &index, name, inline_value, &value, err,
                           errlen) != 0) {
                return -1;
            }
            if (strcmp(value, "rate-limited") == 0) {
                parsed_mode = FIXTURE_MODE_RATE_LIMITED;
            } else if (strcmp(value, "topspeed") == 0) {
                parsed_mode = FIXTURE_MODE_TOPSPEED;
            } else {
                set_error(err, errlen,
                          "--mode must be 'rate-limited' or 'topspeed', got '%s'",
                          value);
                return -1;
            }
            if (opts->mode != FIXTURE_MODE_UNSET && opts->mode != parsed_mode) {
                set_error(err, errlen,
                          "--mode conflicts with an earlier mode selection");
                return -1;
            }
            opts->mode = parsed_mode;
        } else if (strcmp(name, "--rate-limit") == 0) {
            if (inline_value != NULL) {
                set_error(err, errlen, "--rate-limit does not take a value");
                return -1;
            }
            if (opts->mode == FIXTURE_MODE_TOPSPEED) {
                set_error(err, errlen,
                          "--rate-limit conflicts with --mode topspeed");
                return -1;
            }
            opts->mode = FIXTURE_MODE_RATE_LIMITED;
        } else if (strcmp(name, "--iface") == 0 || strcmp(name, "-i") == 0) {
            const char *value = NULL;
            if (need_value(argc, argv, &index, name, inline_value, &value, err,
                           errlen) != 0) {
                return -1;
            }
            if (!valid_iface_name(value)) {
                set_error(err, errlen,
                          "interface name '%s' must be 1..%u characters without "
                          "spaces, '/' or ':'",
                          value, FIXTURE_MAX_IFACE_LEN);
                return -1;
            }
            snprintf(opts->iface, sizeof opts->iface, "%s", value);
            iface_seen = true;
        } else if (strcmp(name, "--instances") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->instances, 1,
                                      FIXTURE_MAX_INSTANCES, err, errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--frame-size") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->frame_size,
                                      FIXTURE_MIN_FRAME_SIZE,
                                      FIXTURE_MAX_FRAME_SIZE, err, errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--block-size") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->block_size,
                                      FIXTURE_MIN_BLOCK_SIZE,
                                      FIXTURE_MAX_BLOCK_SIZE, err, errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--block-nr") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->block_nr, 1, FIXTURE_MAX_BLOCK_NR,
                                      err, errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--snaplen") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->snaplen, FIXTURE_MIN_CAPTURED_FRAME_LEN,
                                      65535u, err, errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--captured-frame-len") == 0 ||
                   strcmp(name, "--pcap-frame-len") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->captured_frame_len,
                                      FIXTURE_MIN_CAPTURED_FRAME_LEN,
                                      FIXTURE_MAX_CAPTURED_FRAME_LEN, err,
                                      errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--interval-ms") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->interval_ms,
                                      FIXTURE_MIN_INTERVAL_MS,
                                      FIXTURE_MAX_INTERVAL_MS, err, errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--block-timeout-ms") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->block_timeout_ms,
                                      FIXTURE_MIN_BLOCK_TIMEOUT_MS,
                                      FIXTURE_MAX_BLOCK_TIMEOUT_MS, err,
                                      errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--cpu-window-ms") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->cpu_window_ms,
                                      FIXTURE_MIN_CPU_WINDOW_MS,
                                      FIXTURE_MAX_CPU_WINDOW_MS, err,
                                      errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--duration") == 0) {
            if (parse_unsigned_option(argc, argv, &index, name, inline_value,
                                      &opts->duration_sec, 0,
                                      FIXTURE_MAX_DURATION_SEC, err, errlen) != 0) {
                return -1;
            }
        } else if (strcmp(name, "--run-id") == 0) {
            const char *value = NULL;
            if (need_value(argc, argv, &index, name, inline_value, &value, err,
                           errlen) != 0) {
                return -1;
            }
            if (!valid_run_id(value)) {
                set_error(err, errlen,
                          "run id '%s' may only contain letters, digits, '.', "
                          "'-' and '_'",
                          value);
                return -1;
            }
            snprintf(opts->run_id, sizeof opts->run_id, "%s", value);
            run_id_seen = true;
        } else if (strcmp(name, "--stats-path") == 0) {
            const char *value = NULL;
            if (need_value(argc, argv, &index, name, inline_value, &value, err,
                           errlen) != 0) {
                return -1;
            }
            if (*value == '\0' || strlen(value) >= sizeof opts->stats_path) {
                set_error(err, errlen,
                          "stats path must be non-empty and shorter than %zu "
                          "characters",
                          sizeof opts->stats_path);
                return -1;
            }
            snprintf(opts->stats_path, sizeof opts->stats_path, "%s", value);
            stats_path_seen = true;
        } else {
            set_error(err, errlen, "unknown option '%s'", arg);
            return -1;
        }
    }

    if (!iface_seen) {
        set_error(err, errlen, "--iface is required");
        return -1;
    }
    if (opts->mode == FIXTURE_MODE_UNSET) {
        set_error(err, errlen,
                  "one of --rate-limit or --mode rate-limited|topspeed is "
                  "required so evidence can be separated by mode");
        return -1;
    }
    if (!run_id_seen) {
        default_run_id(opts->run_id, sizeof opts->run_id);
    }
    if (!stats_path_seen) {
        int written = snprintf(opts->stats_path, sizeof opts->stats_path,
                               "/var/lib/poc/evidence/%s/fixture-stats.jsonl",
                               opts->run_id);
        if (written < 0 || (size_t)written >= sizeof opts->stats_path) {
            set_error(err, errlen, "default stats path is too long");
            return -1;
        }
    }

    if (!is_power_of_two(opts->frame_size)) {
        set_error(err, errlen, "--frame-size must be a power of two");
        return -1;
    }
    if (!is_power_of_two(opts->block_size)) {
        set_error(err, errlen, "--block-size must be a power of two");
        return -1;
    }
    if (opts->frame_size > opts->block_size) {
        set_error(err, errlen, "--frame-size must not exceed --block-size");
        return -1;
    }
    unsigned needed = (TPACKET3_HDRLEN + opts->snaplen + 15u) & ~15u;
    if (needed > opts->frame_size) {
        set_error(err, errlen,
                  "--frame-size %u is too small for TPACKET_V3 header plus "
                  "snaplen (needs %u)",
                  opts->frame_size, needed);
        return -1;
    }
    if (opts->block_nr > 0 &&
        (uint64_t)opts->block_size * opts->block_nr > (1024ull * 1024ull * 1024ull)) {
        set_error(err, errlen, "ring size must not exceed 1 GiB");
        return -1;
    }
    if (opts->captured_frame_len + FIXTURE_WIRE_OVERHEAD_BYTES >
        opts->frame_size) {
        set_error(err, errlen,
                  "--captured-frame-len %u does not fit --frame-size %u",
                  opts->captured_frame_len, opts->frame_size);
        return -1;
    }
    return 0;
}

void options_usage(FILE *out, const char *prog)
{
    const char *name = (prog == NULL || *prog == '\0') ? "measurement-fixture"
                                                       : prog;
    fprintf(out, "%s\n", FIXTURE_BANNER);
    fprintf(out,
            "Usage: %s --iface <name> [options]\n"
            "\n"
            "This binary measures one question only: with 64 B wire frames at\n"
            "1,488,095 frames/s, does the AF_PACKET TPACKET_V3 receive path drop\n"
            "inside a documented 8-CPU budget, and does it still hold when four\n"
            "independent fanout groups each receive the full rate?\n"
            "\n"
            "It receives and counts only. It does not reassemble, parse, decode\n"
            "protocols, forward, or write pcap. It does not implement the frozen\n"
            "capture contract v0.2 and is not the capture entry point.\n"
            "\n"
            "Every instance gets its own socket and its own PACKET_FANOUT_HASH\n"
            "group with id 1..4, so every instance receives the full stream.\n"
            "Sockets are created after the process cgroup exists; start the\n"
            "process with systemd-run so the documented limits apply.\n"
            "\n"
            "Statistics are the timing channel and are written as JSONL to\n"
            "  <stats-path> (default /var/lib/poc/evidence/<run-id>/fixture-stats.jsonl).\n"
            "There is deliberately no HTTP or metrics port at all; nothing is\n"
            "reported over the network.\n"
            "\n"
            "Options:\n"
            "  -i, --iface NAME           interface to receive on (required)\n"
            "      --mode MODE            rate-limited (criterion run) or\n"
            "                             topspeed (upper-bound reference only)\n"
            "      --rate-limit           shorthand for --mode rate-limited\n"
            "      --instances N          independent sockets/fanout groups, 1..4\n"
            "                             (default 1; 1 and 4 are the conclusion cases)\n"
            "      --frame-size BYTES     TPACKET_V3 frame size (default 2048)\n"
            "      --block-size BYTES     ring block size (default 1048576)\n"
            "      --block-nr N           ring block count (default 32)\n"
            "      --block-timeout-ms N   block retire timeout (default 100)\n"
            "      --snaplen BYTES        captured bytes per frame (default 96)\n"
            "      --captured-frame-len B captured frame length in the replay pcap,\n"
            "                             FCS excluded (default 60; 64 for b64.pcap)\n"
            "                             (--pcap-frame-len is accepted as an alias)\n"
            "      --interval-ms N        per-second stats interval (default 1000)\n"
            "      --cpu-window-ms N      instantaneous CPU peak window (default 100)\n"
            "      --duration SEC         stop after SEC seconds, 0 = until signal\n"
            "      --run-id ID            evidence directory name (default UTC time)\n"
            "      --stats-path PATH      JSONL output file (overrides default)\n"
            "  -h, --help                 show this text\n"
            "  -V, --version              show version and commit\n"
            "\n"
            "Frame accounting:\n"
            "  64 B on the wire means Ethernet frame with FCS, without preamble\n"
            "  or inter-frame gap. pcap stores 60 B because FCS is not captured.\n"
            "  Per-frame wire cost is 8 B preamble+SFD + 12 B IFG + 4 B FCS = 24 B,\n"
            "  so 60 B in pcap costs 84 B of line time and 1e9/(84*8) = 1,488,095\n"
            "  frames/s is 1 Gbps. The reported wire_frame_len is this 84 B line\n"
            "  cost; the FCS-included Ethernet frame itself is 64 B. Replaying\n"
            "  b64.pcap (64 B captured) at the same\n"
            "  frame rate costs 88 B per frame, about 1.048 Gbps, and is reported\n"
            "  separately as extra stress rather than as the 1 Gbps criterion.\n"
            "\n"
            "Resource budget:\n"
            "  Run under AllowedCPUs=0-7, MemoryMax=16G, CPUQuota=800%%. The fixture\n"
            "  never relaxes these limits. If the allowed CPU budget differs from\n"
            "  the documented 8 cores, or measured utilization reaches %u%% of the\n"
            "  budget, the summary reports INCONCLUSIVE instead of blaming drops.\n"
            "  --mode is mandatory: rate-limited runs are criterion runs, topspeed\n"
            "  runs are reference-only and are never judged against 1 Gbps.\n",
            name, (unsigned)FIXTURE_SATURATION_PERCENT);
}

void options_print(FILE *out, const struct options *opts)
{
    unsigned long long ring_bytes =
        (unsigned long long)opts->block_size * opts->block_nr;
    fprintf(out, "mode:                 %s (%s)\n",
            options_mode_name(opts->mode),
            opts->mode == FIXTURE_MODE_TOPSPEED
                ? "upper-bound reference, not the 1 Gbps criterion"
                : "criterion run");
    fprintf(out, "interface:            %s\n", opts->iface);
    fprintf(out, "instances:            %u\n", opts->instances);
    fprintf(out, "frame_size:           %u B\n", opts->frame_size);
    fprintf(out, "block_size:           %u B\n", opts->block_size);
    fprintf(out, "block_nr:             %u\n", opts->block_nr);
    fprintf(out, "ring bytes/instance:  %llu B\n", ring_bytes);
    fprintf(out, "snaplen:              %u B\n", opts->snaplen);
    fprintf(out, "fanout ids:           ");
    for (unsigned i = 0; i < opts->instances; i++) {
        fprintf(out, "%s%d", i == 0 ? "" : ",", options_fanout_id(i));
    }
    fprintf(out, "\nfanout type:          PACKET_FANOUT_HASH\n");
    fprintf(out, "block timeout:        %u ms\n", opts->block_timeout_ms);
    fprintf(out, "stats interval:       %u ms\n", opts->interval_ms);
    fprintf(out, "CPU peak window:      %u ms\n", opts->cpu_window_ms);
    fprintf(out, "captured_frame_len:   %u B (pcap, FCS excluded)\n",
            opts->captured_frame_len);
    fprintf(out, "fcs frame length:     %u B (Ethernet frame with FCS, no "
                 "preamble/IFG)\n",
            opts->captured_frame_len + FIXTURE_FCS_BYTES);
    fprintf(out, "wire_frame_len:       %u B (per-frame line cost, incl. 24 B "
                 "preamble/IFG/FCS)\n",
            opts->captured_frame_len + FIXTURE_WIRE_OVERHEAD_BYTES);
    fprintf(out, "target pps:           %llu frames/s\n",
            (unsigned long long)FIXTURE_TARGET_PPS);
    fprintf(out, "target_line_rate_gbps: %.3f Gbps\n",
            report_wire_gbps(FIXTURE_TARGET_PPS, opts->captured_frame_len));
    fprintf(out, "duration:             %u s%s\n", opts->duration_sec,
            opts->duration_sec == 0 ? " (until signal)" : "");
    fprintf(out, "run id:               %s\n", opts->run_id);
    fprintf(out, "stats path:           %s\n", opts->stats_path);
    fprintf(out, "version:              %s (commit %s)\n", FIXTURE_VERSION,
            FIXTURE_COMMIT);
}
