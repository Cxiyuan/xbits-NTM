#include "tests.h"

#include "../src/fixture.h"

static void test_parse_cpu_list(void)
{
    unsigned count = 0;
    CHECK_EQ_U64(platform_parse_cpu_list("0-7", &count), 0);
    CHECK_EQ_U64(count, 8);
    CHECK_EQ_U64(platform_parse_cpu_list("0", &count), 0);
    CHECK_EQ_U64(count, 1);
    CHECK_EQ_U64(platform_parse_cpu_list("0-0", &count), 0);
    CHECK_EQ_U64(count, 1);
    CHECK_EQ_U64(platform_parse_cpu_list("0-3,8-9", &count), 0);
    CHECK_EQ_U64(count, 6);
    CHECK_EQ_U64(platform_parse_cpu_list("10-12,0", &count), 0);
    CHECK_EQ_U64(count, 4);

    CHECK(platform_parse_cpu_list("", &count) != 0);
    CHECK(platform_parse_cpu_list("a", &count) != 0);
    CHECK(platform_parse_cpu_list("1-", &count) != 0);
    CHECK(platform_parse_cpu_list("-1", &count) != 0);
    CHECK(platform_parse_cpu_list("3-1", &count) != 0);
    CHECK(platform_parse_cpu_list("1,", &count) != 0);
    CHECK(platform_parse_cpu_list("1-2-3", &count) != 0);
    CHECK(platform_parse_cpu_list("1 2", &count) != 0);
    CHECK(platform_parse_cpu_list("0,,1", &count) != 0);
    CHECK(platform_parse_cpu_list("0-4294967295", &count) != 0);
    CHECK(platform_parse_cpu_list(NULL, &count) != 0);
    CHECK(platform_parse_cpu_list("0-7", NULL) != 0);
}

static void test_read_env(void)
{
    struct runtime_env env;
    platform_read_env(&env);
    CHECK(env.cpuset[0] != '\0');
    CHECK(env.kernel[0] != '\0');
    CHECK(env.memory_limit[0] != '\0');
    CHECK(env.cpu_quota[0] != '\0');
    CHECK(env.hostname[0] != '\0');
}

void test_platform(void)
{
    test_parse_cpu_list();
    test_read_env();
}
