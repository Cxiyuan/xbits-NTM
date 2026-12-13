#include "tests.h"

#include "../src/fixture.h"

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_parse_numbers(void)
{
    uint64_t value64 = 0;
    unsigned value32 = 0;

    CHECK_EQ_U64(util_parse_u64("0", &value64), 0);
    CHECK_EQ_U64(value64, 0);
    CHECK_EQ_U64(util_parse_u64("1488095", &value64), 0);
    CHECK_EQ_U64(value64, 1488095);
    CHECK_EQ_U64(util_parse_u64("18446744073709551615", &value64), 0);
    CHECK(util_parse_u64("", &value64) != 0);
    CHECK(util_parse_u64("-1", &value64) != 0);
    CHECK(util_parse_u64("+1", &value64) != 0);
    CHECK(util_parse_u64("12x", &value64) != 0);
    CHECK(util_parse_u64(" 1", &value64) != 0);
    CHECK(util_parse_u64("18446744073709551616", &value64) != 0);

    CHECK_EQ_U64(util_parse_u32("4294967295", &value32), 0);
    CHECK_EQ_U64(value32, 4294967295u);
    CHECK(util_parse_u32("4294967296", &value32) != 0);
    CHECK(util_parse_u32("abc", &value32) != 0);
    CHECK(util_parse_u32("7", NULL) != 0);
}

static void test_format_numbers(void)
{
    char buffer[64];

    util_format_u64(0, buffer, sizeof buffer);
    CHECK(strcmp(buffer, "0") == 0);
    util_format_u64(999, buffer, sizeof buffer);
    CHECK(strcmp(buffer, "999") == 0);
    util_format_u64(1000, buffer, sizeof buffer);
    CHECK(strcmp(buffer, "1,000") == 0);
    util_format_u64(1488095, buffer, sizeof buffer);
    CHECK(strcmp(buffer, "1,488,095") == 0);
    util_format_u64(1234567890, buffer, sizeof buffer);
    CHECK(strcmp(buffer, "1,234,567,890") == 0);

    util_format_human_bytes(0, buffer, sizeof buffer);
    CHECK(strcmp(buffer, "0 B") == 0);
    util_format_human_bytes(1024, buffer, sizeof buffer);
    CHECK(strcmp(buffer, "1.00 KiB") == 0);
    util_format_human_bytes(1024 * 1024, buffer, sizeof buffer);
    CHECK(strcmp(buffer, "1.00 MiB") == 0);
    util_format_human_bytes(16ull * 1024 * 1024 * 1024, buffer, sizeof buffer);
    CHECK(strcmp(buffer, "16.00 GiB") == 0);
}

static void test_time_helpers(void)
{
    uint64_t first = util_now_monotonic_ns();
    uint64_t second = util_now_monotonic_ns();
    char stamp[64];

    CHECK(first > 0);
    CHECK(second >= first);
    CHECK(util_process_cpu_seconds() >= 0.0);
    util_iso8601_now(stamp, sizeof stamp);
    CHECK(strlen(stamp) >= 20);
    CHECK_STR_CONTAINS(stamp, "T");
    CHECK(stamp[strlen(stamp) - 1] == 'Z');
}

static void test_mkdir_p(void)
{
    char root[128];
    char nested[192];
    struct stat info;

    snprintf(root, sizeof root, "/tmp/fixture-util-%ld", (long)getpid());
    snprintf(nested, sizeof nested, "%s/a/b", root);
    CHECK_EQ_U64(util_mkdir_p(nested, 0750), 0);
    CHECK(stat(nested, &info) == 0);
    CHECK(S_ISDIR(info.st_mode));
    CHECK_EQ_U64(util_mkdir_p(nested, 0750), 0);
    CHECK(rmdir(nested) == 0);
    snprintf(nested, sizeof nested, "%s/a", root);
    CHECK(rmdir(nested) == 0);
    CHECK(rmdir(root) == 0);
}

static void test_json_escaping(void)
{
    char *text = NULL;
    size_t length = 0;
    FILE *stream = open_memstream(&text, &length);
    CHECK(stream != NULL);
    CHECK_EQ_U64(util_write_json_string(stream, "a\"b\\c\n\t"), 0);
    fclose(stream);
    CHECK(text != NULL);
    CHECK(strcmp(text, "\"a\\\"b\\\\c\\n\\t\"") == 0);
    free(text);

    text = NULL;
    length = 0;
    stream = open_memstream(&text, &length);
    CHECK(stream != NULL);
    CHECK_EQ_U64(util_write_json_string(stream, "\x01"), 0);
    fclose(stream);
    CHECK(text != NULL);
    CHECK(strcmp(text, "\"\\u0001\"") == 0);
    free(text);
}

void test_util(void)
{
    test_parse_numbers();
    test_format_numbers();
    test_time_helpers();
    test_mkdir_p();
    test_json_escaping();
}
