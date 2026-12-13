#ifndef TESTS_H
#define TESTS_H

#include <stdio.h>
#include <string.h>

void test_fail(const char *file, int line, const char *format, ...);
void test_options(void);
void test_stats(void);
void test_ring(void);
void test_jsonl(void);
void test_report(void);
void test_platform(void);
void test_util(void);

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            test_fail(__FILE__, __LINE__, "CHECK failed: %s", #condition);    \
        }                                                                     \
    } while (0)

#define CHECK_EQ_U64(actual, expected)                                        \
    do {                                                                      \
        unsigned long long check_actual = (unsigned long long)(actual);       \
        unsigned long long check_expected = (unsigned long long)(expected);   \
        if (check_actual != check_expected) {                                 \
            test_fail(__FILE__, __LINE__,                                     \
                      "expected %llu, got %llu (%s)", check_expected,         \
                      check_actual, #actual);                                 \
        }                                                                     \
    } while (0)

#define CHECK_NEAR(actual, expected, epsilon)                                 \
    do {                                                                      \
        double check_actual = (actual);                                       \
        double check_expected = (expected);                                   \
        double check_epsilon = (epsilon);                                     \
        if (!(((check_actual) - (check_expected) <= check_epsilon) &&         \
              ((check_expected) - (check_actual) <= check_epsilon))) {        \
            test_fail(__FILE__, __LINE__,                                     \
                      "expected %.6f +/- %.6f, got %.6f (%s)",                \
                      check_expected, check_epsilon, check_actual, #actual);  \
        }                                                                     \
    } while (0)

#define CHECK_STR_CONTAINS(haystack, needle)                                  \
    do {                                                                      \
        const char *check_haystack = (haystack);                              \
        const char *check_needle = (needle);                                  \
        if (check_haystack == NULL || strstr(check_haystack, check_needle) == \
                                          NULL) {                             \
            test_fail(__FILE__, __LINE__, "missing substring: %s",            \
                      check_needle);                                          \
        }                                                                     \
    } while (0)

#define CHECK_ORDERED(haystack, first, second)                                \
    do {                                                                      \
        const char *check_haystack = (haystack);                              \
        const char *check_first = strstr(check_haystack, first);              \
        const char *check_second = strstr(check_haystack, second);            \
        if (check_first == NULL || check_second == NULL ||                    \
            check_first >= check_second) {                                    \
            test_fail(__FILE__, __LINE__, "expected '%s' before '%s'",        \
                      first, second);                                         \
        }                                                                     \
    } while (0)

#endif /* TESTS_H */
