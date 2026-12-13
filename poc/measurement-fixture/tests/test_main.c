#include "tests.h"

#include <stdarg.h>
#include <stdlib.h>

static int failures = 0;

void test_fail(const char *file, int line, const char *format, ...)
{
    va_list args;
    failures++;
    fprintf(stderr, "FAIL %s:%d: ", file, line);
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fputc('\n', stderr);
}

struct suite {
    const char *name;
    void (*run)(void);
};

int main(void)
{
    static const struct suite suites[] = {
        {"options", test_options}, {"stats", test_stats},
        {"ring", test_ring},       {"jsonl", test_jsonl},
        {"report", test_report},   {"platform", test_platform},
        {"util", test_util},
    };

    for (size_t i = 0; i < sizeof suites / sizeof suites[0]; i++) {
        int before = failures;
        printf("== %s ==\n", suites[i].name);
        suites[i].run();
        printf("-- %s: %s\n", suites[i].name,
               failures == before ? "ok" : "FAILED");
    }
    printf("unit tests: %d failure(s)\n", failures);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
