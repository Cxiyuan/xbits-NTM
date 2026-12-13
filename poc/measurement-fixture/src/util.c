#include "fixture.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

uint64_t util_now_monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

double util_process_cpu_seconds(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) {
        return 0.0;
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

void util_iso8601_now(char *buf, size_t len)
{
    struct timespec ts;
    struct tm tm_value;
    if (len == 0) {
        return;
    }
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 ||
        gmtime_r(&ts.tv_sec, &tm_value) == NULL) {
        snprintf(buf, len, "unknown");
        return;
    }
    size_t used = strftime(buf, len, "%Y-%m-%dT%H:%M:%S", &tm_value);
    if (used == 0 || used + 5 >= len) {
        snprintf(buf, len, "unknown");
        return;
    }
    snprintf(buf + used, len - used, ".%03ldZ", ts.tv_nsec / 1000000L);
}

int util_parse_u64(const char *text, uint64_t *out)
{
    char *end = NULL;
    unsigned long long value;
    if (text == NULL || out == NULL || !isdigit((unsigned char)text[0])) {
        return -1;
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)value;
    return 0;
}

int util_parse_u32(const char *text, unsigned *out)
{
    uint64_t value = 0;
    if (out == NULL || util_parse_u64(text, &value) != 0 || value > UINT_MAX) {
        return -1;
    }
    *out = (unsigned)value;
    return 0;
}

void util_format_u64(uint64_t value, char *buf, size_t len)
{
    char raw[32];
    size_t raw_len;
    size_t out = 0;

    if (len == 0) {
        return;
    }
    raw_len = (size_t)snprintf(raw, sizeof raw, "%llu",
                               (unsigned long long)value);
    for (size_t i = 0; i < raw_len; i++) {
        size_t remaining = raw_len - i;
        if (i > 0 && remaining % 3 == 0) {
            if (out + 1 >= len) {
                break;
            }
            buf[out++] = ',';
        }
        if (out + 1 >= len) {
            break;
        }
        buf[out++] = raw[i];
    }
    buf[out] = '\0';
}

void util_format_human_bytes(uint64_t bytes, char *buf, size_t len)
{
    static const char *units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double value = (double)bytes;
    size_t unit = 0;

    while (value >= 1024.0 && unit + 1 < sizeof units / sizeof units[0]) {
        value /= 1024.0;
        unit++;
    }
    if (unit == 0) {
        snprintf(buf, len, "%llu B", (unsigned long long)bytes);
    } else {
        snprintf(buf, len, "%.2f %s", value, units[unit]);
    }
}

int util_mkdir_p(const char *path, unsigned mode)
{
    char copy[PATH_MAX];
    size_t len;

    if (path == NULL || *path == '\0') {
        return -1;
    }
    len = strlen(path);
    if (len >= sizeof copy) {
        return -1;
    }
    memcpy(copy, path, len + 1);

    for (char *cursor = copy + 1; *cursor != '\0'; cursor++) {
        if (*cursor != '/') {
            continue;
        }
        *cursor = '\0';
        if (mkdir(copy, (mode_t)mode) != 0 && errno != EEXIST) {
            return -1;
        }
        *cursor = '/';
    }
    if (mkdir(copy, (mode_t)mode) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

int util_write_json_string(FILE *out, const char *text)
{
    if (fputc('"', out) == EOF) {
        return -1;
    }
    for (const unsigned char *cursor = (const unsigned char *)text;
         *cursor != '\0'; cursor++) {
        const char *escape;
        switch (*cursor) {
        case '"':
            escape = "\\\"";
            break;
        case '\\':
            escape = "\\\\";
            break;
        case '\n':
            escape = "\\n";
            break;
        case '\r':
            escape = "\\r";
            break;
        case '\t':
            escape = "\\t";
            break;
        default:
            escape = NULL;
            break;
        }
        if (escape != NULL) {
            if (fputs(escape, out) == EOF) {
                return -1;
            }
        } else if (*cursor < 0x20) {
            if (fprintf(out, "\\u%04x", (unsigned)*cursor) < 0) {
                return -1;
            }
        } else if (fputc((int)*cursor, out) == EOF) {
            return -1;
        }
    }
    if (fputc('"', out) == EOF) {
        return -1;
    }
    return 0;
}
