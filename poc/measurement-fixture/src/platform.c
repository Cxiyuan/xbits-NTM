#include "fixture.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

static int read_first_line(const char *path, char *buf, size_t len)
{
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        return -1;
    }
    if (fgets(buf, (int)len, file) == NULL) {
        fclose(file);
        return -1;
    }
    fclose(file);
    size_t used = strlen(buf);
    while (used > 0 && isspace((unsigned char)buf[used - 1])) {
        buf[--used] = '\0';
    }
    return 0;
}

/*
 * Parse the Cpus_allowed_list format used by /proc/self/status: comma-separated
 * single CPU ids or inclusive ranges, for example "0-7" or "0-3,8-9".
 */
int platform_parse_cpu_list(const char *text, unsigned *count)
{
    const char *cursor;
    uint64_t total = 0;

    if (text == NULL || count == NULL || *text == '\0') {
        return -1;
    }
    cursor = text;
    while (*cursor != '\0') {
        char *end = NULL;
        unsigned long low;
        unsigned long high;

        if (!isdigit((unsigned char)*cursor)) {
            return -1;
        }
        errno = 0;
        low = strtoul(cursor, &end, 10);
        if (errno != 0 || end == cursor) {
            return -1;
        }
        high = low;
        cursor = end;
        if (*cursor == '-') {
            cursor++;
            if (!isdigit((unsigned char)*cursor)) {
                return -1;
            }
            errno = 0;
            high = strtoul(cursor, &end, 10);
            if (errno != 0 || end == cursor || high < low) {
                return -1;
            }
            cursor = end;
        }
        total += (uint64_t)(high - low) + 1u;
        if (total > UINT32_MAX) {
            return -1;
        }
        if (*cursor == ',') {
            cursor++;
            if (*cursor == '\0') {
                return -1;
            }
        } else if (*cursor != '\0') {
            return -1;
        }
    }
    *count = (unsigned)total;
    return 0;
}

static void read_cpuset(struct runtime_env *env)
{
    FILE *file = fopen("/proc/self/status", "r");
    char line[256];

    snprintf(env->cpuset, sizeof env->cpuset, "unknown");
    env->allowed_cpus = 0;
    if (file == NULL) {
        return;
    }
    while (fgets(line, sizeof line, file) != NULL) {
        if (strncmp(line, "Cpus_allowed_list:", 18) != 0) {
            continue;
        }
        char *value = line + 18;
        while (*value == ' ' || *value == '\t') {
            value++;
        }
        size_t used = strlen(value);
        while (used > 0 && isspace((unsigned char)value[used - 1])) {
            value[--used] = '\0';
        }
        if (used > 0 && used < sizeof env->cpuset) {
            memcpy(env->cpuset, value, used + 1);
            unsigned parsed = 0;
            if (platform_parse_cpu_list(env->cpuset, &parsed) == 0) {
                env->allowed_cpus = parsed;
            }
        }
        break;
    }
    fclose(file);
}

/*
 * /sys/fs/cgroup is often a cgroup namespace root rather than the directory
 * that contains this process. Resolve the process path from /proc/self/cgroup
 * first, then fall back to the mount root. The reported limit must be the one
 * that applies to this process, not some parent's.
 */
static void read_cgroup_paths(char *unified, size_t unified_len, char *memory_v1,
                              size_t memory_v1_len)
{
    FILE *file = fopen("/proc/self/cgroup", "r");
    char line[512];

    unified[0] = '\0';
    memory_v1[0] = '\0';
    if (file == NULL) {
        return;
    }
    while (fgets(line, sizeof line, file) != NULL) {
        size_t used;
        if (strncmp(line, "0::", 3) == 0) {
            used = strlen(line + 3);
            while (used > 0 && isspace((unsigned char)line[3 + used - 1])) {
                used--;
            }
            if (used < unified_len) {
                memcpy(unified, line + 3, used);
                unified[used] = '\0';
            }
        } else {
            const char *memory = strstr(line, ":memory:");
            if (memory == NULL) {
                continue;
            }
            const char *path = strchr(memory + 1, ':');
            if (path == NULL) {
                continue;
            }
            path++;
            used = strlen(path);
            while (used > 0 && isspace((unsigned char)path[used - 1])) {
                used--;
            }
            if (used < memory_v1_len) {
                memcpy(memory_v1, path, used);
                memory_v1[used] = '\0';
            }
        }
    }
    fclose(file);
}

static int read_cgroup_text(const char *unified_name, const char *v1_name,
                            char *out, size_t out_len)
{
    char unified[256];
    char memory_v1[256];
    char candidate[7][512];
    const char *paths[7] = {candidate[0], candidate[1], candidate[2],
                            candidate[3], candidate[4], candidate[5],
                            candidate[6]};

    read_cgroup_paths(unified, sizeof unified, memory_v1, sizeof memory_v1);
    snprintf(candidate[0], sizeof candidate[0], "/sys/fs/cgroup%s/%s", unified,
             unified_name);
    snprintf(candidate[1], sizeof candidate[1], "/sys/fs/cgroup/%s",
             unified_name);
    snprintf(candidate[2], sizeof candidate[2],
             "/sys/fs/cgroup/memory%s/%s", memory_v1, v1_name);
    snprintf(candidate[3], sizeof candidate[3], "/sys/fs/cgroup/memory/%s",
             v1_name);
    snprintf(candidate[4], sizeof candidate[4], "/sys/fs/cgroup/cpu/%s",
             v1_name);
    snprintf(candidate[5], sizeof candidate[5],
             "/sys/fs/cgroup/cpu,cpuacct/%s", v1_name);
    snprintf(candidate[6], sizeof candidate[6], "/sys/fs/cgroup/%s", v1_name);
    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        if (read_first_line(paths[i], out, out_len) == 0) {
            return 0;
        }
    }
    return -1;
}

static void read_memory_limit(struct runtime_env *env)
{
    char raw[64];
    uint64_t value = 0;
    char human[32];

    if (read_cgroup_text("memory.max", "memory.limit_in_bytes", raw,
                         sizeof raw) != 0) {
        snprintf(env->memory_limit, sizeof env->memory_limit, "unknown");
        return;
    }
    if (strcmp(raw, "max") == 0) {
        snprintf(env->memory_limit, sizeof env->memory_limit,
                 "max (no cgroup memory limit)");
        return;
    }
    if (util_parse_u64(raw, &value) != 0) {
        snprintf(env->memory_limit, sizeof env->memory_limit, "unknown");
        return;
    }
    /* cgroup v1 reports a sentinel close to 2^63 for "unlimited". */
    if (value > (1ull << 60)) {
        snprintf(env->memory_limit, sizeof env->memory_limit,
                 "max (no cgroup memory limit)");
        return;
    }
    util_format_human_bytes(value, human, sizeof human);
    snprintf(env->memory_limit, sizeof env->memory_limit, "%s (%llu B)", human,
             (unsigned long long)value);
}

static void set_cpu_quota(struct runtime_env *env, uint64_t quota,
                          uint64_t period)
{
    env->cpu_quota_cores = (double)quota / (double)period;
    snprintf(env->cpu_quota, sizeof env->cpu_quota, "%.2f cores (%llu/%llu us)",
             env->cpu_quota_cores, (unsigned long long)quota,
             (unsigned long long)period);
}

static void read_cpu_quota(struct runtime_env *env)
{
    char raw[64];

    env->cpu_quota_cores = 0.0;
    snprintf(env->cpu_quota, sizeof env->cpu_quota, "unknown");
    if (read_cgroup_text("cpu.max", "cpu.cfs_quota_us", raw, sizeof raw) != 0) {
        return;
    }
    if (strcmp(raw, "max") == 0) {
        snprintf(env->cpu_quota, sizeof env->cpu_quota,
                 "max (no cgroup CPU quota)");
        return;
    }

    if (strchr(raw, ' ') != NULL) {
        char quota_text[32] = {0};
        char period_text[32] = {0};
        uint64_t quota = 0;
        uint64_t period = 0;
        if (sscanf(raw, "%31s %31s", quota_text, period_text) == 2 &&
            util_parse_u64(quota_text, &quota) == 0 &&
            util_parse_u64(period_text, &period) == 0 && period > 0) {
            set_cpu_quota(env, quota, period);
        }
        return;
    }

    {
        uint64_t quota = 0;
        char period_raw[64] = {0};
        uint64_t period = 0;
        if (util_parse_u64(raw, &quota) != 0 || quota == 0) {
            return;
        }
        if (read_cgroup_text("cpu.max", "cpu.cfs_period_us", period_raw,
                             sizeof period_raw) != 0 ||
            util_parse_u64(period_raw, &period) != 0 || period == 0) {
            return;
        }
        set_cpu_quota(env, quota, period);
    }
}

void platform_read_cgroup_limits(struct runtime_env *env)
{
    read_memory_limit(env);
    read_cpu_quota(env);
}

void platform_read_env(struct runtime_env *env)
{
    struct utsname uts;

    memset(env, 0, sizeof *env);
    read_cpuset(env);

    if (gethostname(env->hostname, sizeof env->hostname) != 0) {
        snprintf(env->hostname, sizeof env->hostname, "unknown");
    }
    env->hostname[sizeof env->hostname - 1] = '\0';

    if (uname(&uts) == 0) {
        snprintf(env->kernel, sizeof env->kernel, "%s %s", uts.sysname,
                 uts.release);
    } else {
        snprintf(env->kernel, sizeof env->kernel, "unknown");
    }

    platform_read_cgroup_limits(env);
}
