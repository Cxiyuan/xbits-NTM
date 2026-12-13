#include "tests.h"

#include "../src/fixture.h"

#include <stdlib.h>

static void fill_options(struct options *opts, unsigned instances)
{
    options_defaults(opts);
    opts->mode = FIXTURE_MODE_RATE_LIMITED;
    snprintf(opts->iface, sizeof opts->iface, "ens160");
    snprintf(opts->run_id, sizeof opts->run_id, "run-test");
    snprintf(opts->stats_path, sizeof opts->stats_path,
             "/tmp/run-test/fixture-stats.jsonl");
    opts->instances = instances;
}

static void fill_run(struct run_summary *run, struct options *opts,
                     struct runtime_env *env, unsigned instances,
                     uint64_t packets_each, uint64_t drops_each,
                     uint64_t freeze_each, double elapsed)
{
    memset(run, 0, sizeof *run);
    memset(env, 0, sizeof *env);
    fill_options(opts, instances);
    snprintf(env->cpuset, sizeof env->cpuset, "0-7");
    env->allowed_cpus = 8;
    snprintf(env->memory_limit, sizeof env->memory_limit, "16.00 GiB");
    snprintf(env->cpu_quota, sizeof env->cpu_quota, "8.00 cores");
    run->opts = opts;
    run->env = env;
    run->instance_count = instances;
    run->elapsed_seconds = elapsed;
    run->sample_count = 5;
    run->cpu_budget_cores = 8.0;
    run->cpu_peak_window_ms = opts->cpu_window_ms;
    run->cpu_budget_matches_documented = true;
    run->peak_cpu_cores = 1.0;
    run->peak_cpu_utilization = 0.125;
    for (unsigned i = 0; i < instances; i++) {
        run->instances[i].index = i + 1;
        run->instances[i].fanout_id = (int)i + 1;
        run->instances[i].totals.rx_packets = packets_each;
        run->instances[i].totals.bytes = packets_each * 60u;
        run->instances[i].totals.tp_drops = drops_each;
        run->instances[i].totals.freeze = freeze_each;
        run->instances[i].peak_pps = 1488095;
    }
    run->peak_total_pps = instances * 1488095u;
}

static char *render(struct run_summary *run)
{
    char *text = NULL;
    size_t length = 0;
    FILE *stream = open_memstream(&text, &length);
    CHECK(stream != NULL);
    report_render(stream, run);
    fclose(stream);
    return text;
}

static void test_wire_math(void)
{
    CHECK_NEAR(report_line_cost_bytes(60), 84.0, 1e-9);
    CHECK_NEAR(report_line_cost_bytes(64), 88.0, 1e-9);
    CHECK_NEAR(report_wire_gbps(1488095, 60), 1.0, 0.0001);
    CHECK_NEAR(report_line_rate_fraction(1488095, 60), 1.0, 0.0001);
    CHECK_NEAR(report_wire_gbps(1488095, 64), 1.0476, 0.001);
    CHECK_NEAR(report_wire_gbps(744047, 60), 0.5, 0.0005);
    CHECK_NEAR(report_wire_gbps(0, 60), 0.0, 1e-12);
}

static void test_verdicts(void)
{
    struct run_summary run;
    struct options opts;
    struct runtime_env env;
    char text[256];

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 0, 0, 10.0);
    CHECK_EQ_U64(report_verdict(&run, run.instances, 1), FIXTURE_VERDICT_PASS);

    fill_run(&run, &opts, &env, 1, 1000000ull * 10ull, 0, 0, 10.0);
    CHECK_EQ_U64(report_verdict(&run, run.instances, 1),
                 FIXTURE_VERDICT_ARRIVAL_LOW);

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 1, 0, 10.0);
    CHECK_EQ_U64(report_verdict(&run, run.instances, 1), FIXTURE_VERDICT_DROPS);

    /* Freeze events are not dropped packets and must not fail the verdict. */
    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 0, 2, 10.0);
    CHECK_EQ_U64(report_verdict(&run, run.instances, 1), FIXTURE_VERDICT_PASS);

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 0, 0, 10.0);
    run.cpu_saturated = true;
    CHECK_EQ_U64(report_verdict(&run, run.instances, 1),
                 FIXTURE_VERDICT_CPU_SATURATED);

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 0, 0, 10.0);
    run.cpu_budget_cores = 16.0;
    run.cpu_budget_matches_documented = false;
    CHECK_EQ_U64(report_verdict(&run, run.instances, 1),
                 FIXTURE_VERDICT_CPU_BUDGET);

    fill_run(&run, &opts, &env, 4, 1488095ull * 10ull, 0, 0, 10.0);
    CHECK_EQ_U64(report_verdict(&run, run.instances, 4), FIXTURE_VERDICT_PASS);

    fill_run(&run, &opts, &env, 4, 1488095ull * 10ull, 0, 0, 10.0);
    run.instances[3].totals.tp_drops = 1;
    CHECK_EQ_U64(report_verdict(&run, run.instances, 4), FIXTURE_VERDICT_DROPS);

    fill_run(&run, &opts, &env, 4, 1488095ull * 5ull, 0, 0, 10.0);
    CHECK_EQ_U64(report_verdict(&run, run.instances, 4),
                 FIXTURE_VERDICT_ARRIVAL_LOW);

    fill_run(&run, &opts, &env, 1, 0, 0, 0, 10.0);
    CHECK_EQ_U64(report_verdict(&run, run.instances, 0),
                 FIXTURE_VERDICT_NOT_RUN);

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 0, 0, 10.0);
    opts.mode = FIXTURE_MODE_TOPSPEED;
    CHECK_EQ_U64(report_verdict(&run, run.instances, 1),
                 FIXTURE_VERDICT_REFERENCE_ONLY);
    opts.mode = FIXTURE_MODE_RATE_LIMITED;
    CHECK_EQ_U64(report_verdict(&run, NULL, 1), FIXTURE_VERDICT_NOT_RUN);

    CHECK_STR_CONTAINS(report_verdict_text(FIXTURE_VERDICT_PASS, text,
                                           sizeof text),
                       "PASS");
    CHECK_STR_CONTAINS(report_verdict_text(FIXTURE_VERDICT_DROPS, text,
                                           sizeof text),
                       "FAIL");
    CHECK_STR_CONTAINS(report_verdict_text(FIXTURE_VERDICT_CPU_SATURATED, text,
                                           sizeof text),
                       "INCONCLUSIVE");
    CHECK_STR_CONTAINS(report_verdict_text(FIXTURE_VERDICT_NOT_RUN, text,
                                           sizeof text),
                       "NOT RUN");
    CHECK_STR_CONTAINS(report_verdict_text(FIXTURE_VERDICT_REFERENCE_ONLY,
                                           text, sizeof text),
                       "REFERENCE ONLY");
}

static void test_render_single(void)
{
    struct run_summary run;
    struct options opts;
    struct runtime_env env;
    char *text;

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 0, 0, 10.0);
    text = render(&run);
    CHECK(text != NULL);
    CHECK_STR_CONTAINS(text, FIXTURE_BANNER);
    CHECK_STR_CONTAINS(text, "Scenario (a)");
    CHECK_STR_CONTAINS(text, "Scenario (b)");
    CHECK_STR_CONTAINS(text, "verdict (rate-limited): PASS");
    CHECK_STR_CONTAINS(text, "NOT RUN: this run used --instances 1");
    CHECK_STR_CONTAINS(text, "captured_frame_len (pcap, FCS excluded): 60 B");
    CHECK_STR_CONTAINS(text, "wire_frame_len (per-frame line cost");
    CHECK_STR_CONTAINS(text, "84 B");
    CHECK_STR_CONTAINS(text, "line_rate_gbps at 84 B/frame");
    CHECK_STR_CONTAINS(text, "mode: rate-limited");
    CHECK_STR_CONTAINS(text, "1.000 Gbps");
    CHECK_STR_CONTAINS(text, "1.048 Gbps");
    CHECK_STR_CONTAINS(text, "b64.pcap stress item");
    CHECK_STR_CONTAINS(text, "fixture CPU saturated:        no");
    CHECK_STR_CONTAINS(text, "CPU budget matches documented 8 cores: yes");
    CHECK_STR_CONTAINS(text, "no HTTP or metrics port");
    CHECK_STR_CONTAINS(text, "attribution:");
    CHECK_STR_CONTAINS(text, "cpu_saturated:        no");
    CHECK_STR_CONTAINS(text, "ring_drop_detected:   no");
    CHECK_STR_CONTAINS(text, "sender_underfill:     no");
    CHECK_STR_CONTAINS(text, "freeze_events:        0");
    CHECK_STR_CONTAINS(text, "over 100 ms windows");
    CHECK_STR_CONTAINS(text, "delivered_packets");
    CHECK_STR_CONTAINS(text, "rx_packets is tp_packets and includes tp_drops");
    free(text);
}

static void test_render_four(void)
{
    struct run_summary run;
    struct options opts;
    struct runtime_env env;
    char *text;

    fill_run(&run, &opts, &env, 4, 1488095ull * 5ull, 0, 0, 5.0);
    text = render(&run);
    CHECK(text != NULL);
    CHECK_STR_CONTAINS(text, "Scenario (a)");
    CHECK_STR_CONTAINS(text, "Scenario (b)");
    CHECK_STR_CONTAINS(text, "NOT RUN: this run used --instances 4");
    CHECK_STR_CONTAINS(text, "verdict (rate-limited): PASS");
    CHECK_STR_CONTAINS(text, "5,952,380");
    CHECK_STR_CONTAINS(text, "aggregate avg line_rate_gbps at 84 B/frame: 4.000 Gbps");
    free(text);
}

static void test_render_intermediate_and_failures(void)
{
    struct run_summary run;
    struct options opts;
    struct runtime_env env;
    char *text;

    fill_run(&run, &opts, &env, 2, 1488095ull * 5ull, 0, 0, 5.0);
    text = render(&run);
    CHECK(text != NULL);
    CHECK_STR_CONTAINS(text, "intermediate run");
    CHECK_STR_CONTAINS(text, "NOT RUN: this run used --instances 2");
    free(text);

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 5, 1, 10.0);
    text = render(&run);
    CHECK_STR_CONTAINS(text, "verdict (rate-limited): FAIL");
    CHECK_STR_CONTAINS(text, "receive-path drops observed");
    CHECK_STR_CONTAINS(text, "freeze_events:        1");
    free(text);

    /* Arrival-low INCONCLUSIVE must still show the observed drop count. */
    fill_run(&run, &opts, &env, 1, 1000000ull * 10ull, 7, 3, 10.0);
    text = render(&run);
    CHECK_STR_CONTAINS(text, "INCONCLUSIVE (arrival below target");
    CHECK_STR_CONTAINS(text, "observed tp_drops=7");
    CHECK_STR_CONTAINS(text, "tp_freeze_q_cnt=3");
    free(text);

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 0, 0, 10.0);
    run.cpu_saturated = true;
    run.peak_cpu_utilization = 0.95;
    text = render(&run);
    CHECK_STR_CONTAINS(text, "fixture CPU saturated:        yes");
    CHECK_STR_CONTAINS(text, "INCONCLUSIVE");
    free(text);

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 0, 0, 10.0);
    run.cpu_budget_matches_documented = false;
    run.cpu_budget_cores = 32.0;
    text = render(&run);
    CHECK_STR_CONTAINS(text, "INCONCLUSIVE");
    CHECK_STR_CONTAINS(text, "CPU budget matches documented 8 cores: no");
    free(text);

    fill_run(&run, &opts, &env, 1, 1488095ull * 10ull, 0, 0, 10.0);
    opts.mode = FIXTURE_MODE_TOPSPEED;
    text = render(&run);
    CHECK_STR_CONTAINS(text, "mode: topspeed");
    CHECK_STR_CONTAINS(text, "REFERENCE ONLY (topspeed; not the 1 Gbps "
                             "criterion)");
    CHECK_STR_CONTAINS(text, "verdict (topspeed)");
    free(text);
}

void test_report(void)
{
    test_wire_math();
    test_verdicts();
    test_render_single();
    test_render_four();
    test_render_intermediate_and_failures();
}
