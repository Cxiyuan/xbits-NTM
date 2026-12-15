#ifndef XBITS_NORMALIZATION_H
#define XBITS_NORMALIZATION_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "xbits_sha256.h"

#define XBITS_NORM_SCHEMA "xbits.ndpi.normalization.v1"
#define XBITS_NORM_RECEIPT_SCHEMA "xbits.ndpi.normalization.receipt.v1"
#define XBITS_NORM_MAX_BYTES 4096
#define XBITS_NORM_MAX_PATH 512
#define XBITS_NORM_MAX_TLS_BLOCKS 256u

struct xbits_norm_config {
    bool present;
    bool ja3s_fingerprint_enabled;
    bool ja4c_fingerprint_enabled;
    unsigned int tls_max_blocks;
    char config_sha256[65];
};

static void xbits_norm_set_error(char *err, size_t err_size, const char *fmt, ...) {
    if (err == NULL || err_size == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static bool xbits_norm_is_absolute_path(const char *path) {
    if (path == NULL) {
        return false;
    }
    size_t len = strlen(path);
    return len >= 2 && len < XBITS_NORM_MAX_PATH && path[0] == '/' && path[len - 1] != '/';
}

static bool xbits_norm_validate_path(const char *path, char *err, size_t err_size) {
    if (!xbits_norm_is_absolute_path(path)) {
        xbits_norm_set_error(err, err_size, "path must be a non-empty absolute file path");
        return false;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT) {
            return true;
        }
        xbits_norm_set_error(err, err_size, "lstat(%s): %s", path, strerror(errno));
        return false;
    }
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        xbits_norm_set_error(err, err_size, "target must be a regular file and must not be a symlink");
        return false;
    }
    return true;
}

static bool xbits_norm_mkdir_p(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return true;
    }
    char tmp[XBITS_NORM_MAX_PATH];
    if (strlen(path) >= sizeof(tmp)) {
        return false;
    }
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') {
        tmp[--len] = '\0';
    }
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return false;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return false;
    }
    struct stat st;
    return stat(tmp, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool xbits_norm_ensure_parent_dir(const char *path) {
    char dir[XBITS_NORM_MAX_PATH];
    if (path == NULL || strlen(path) >= sizeof(dir)) {
        return false;
    }
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash == NULL || slash == dir) {
        return true;
    }
    *slash = '\0';
    return xbits_norm_mkdir_p(dir);
}

static bool xbits_norm_remove_receipt(const char *path, char *err, size_t err_size) {
    if (!xbits_norm_validate_path(path, err, err_size)) {
        return false;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT) {
            return true;
        }
        xbits_norm_set_error(err, err_size, "lstat(%s): %s", path, strerror(errno));
        return false;
    }
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        xbits_norm_set_error(err, err_size, "receipt target must be a regular file and must not be a symlink");
        return false;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        xbits_norm_set_error(err, err_size, "unlink(%s): %s", path, strerror(errno));
        return false;
    }
    return true;
}

static bool xbits_norm_read_regular_file(
        const char *path,
        char *buffer,
        size_t buffer_size,
        size_t *out_len,
        bool *exists,
        char *err,
        size_t err_size) {
    if (!xbits_norm_is_absolute_path(path) || buffer == NULL || out_len == NULL || exists == NULL) {
        xbits_norm_set_error(err, err_size, "invalid normalization file arguments");
        return false;
    }
    *exists = false;
    *out_len = 0;
    struct stat before;
    if (lstat(path, &before) != 0) {
        if (errno == ENOENT) {
            return true;
        }
        xbits_norm_set_error(err, err_size, "lstat(%s): %s", path, strerror(errno));
        return false;
    }
    if (S_ISLNK(before.st_mode) || !S_ISREG(before.st_mode)) {
        xbits_norm_set_error(err, err_size, "normalization snapshot must be a regular file and must not be a symlink");
        return false;
    }
    if (before.st_size < 0 || before.st_size > XBITS_NORM_MAX_BYTES) {
        xbits_norm_set_error(err, err_size, "normalization snapshot exceeds %d bytes", XBITS_NORM_MAX_BYTES);
        return false;
    }
    if ((size_t)before.st_size + 1 > buffer_size) {
        xbits_norm_set_error(err, err_size, "normalization read buffer is too small");
        return false;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        xbits_norm_set_error(err, err_size, "open(%s): %s", path, strerror(errno));
        return false;
    }
    struct stat after;
    if (fstat(fd, &after) != 0) {
        xbits_norm_set_error(err, err_size, "fstat(%s): %s", path, strerror(errno));
        close(fd);
        return false;
    }
    if (!S_ISREG(after.st_mode) || after.st_dev != before.st_dev || after.st_ino != before.st_ino ||
        after.st_size != before.st_size) {
        xbits_norm_set_error(err, err_size, "normalization snapshot changed while it was being opened");
        close(fd);
        return false;
    }
    size_t target = (size_t)after.st_size;
    size_t offset = 0;
    while (offset < target) {
        ssize_t count = read(fd, buffer + offset, target - offset);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            xbits_norm_set_error(err, err_size, "read(%s): %s", path, strerror(errno));
            close(fd);
            return false;
        }
        if (count == 0) {
            xbits_norm_set_error(err, err_size, "normalization snapshot was truncated while reading");
            close(fd);
            return false;
        }
        offset += (size_t)count;
    }
    char extra = 0;
    ssize_t extra_count = 0;
    do {
        extra_count = read(fd, &extra, 1);
    } while (extra_count < 0 && errno == EINTR);
    if (extra_count < 0) {
        xbits_norm_set_error(err, err_size, "read(%s): %s", path, strerror(errno));
        close(fd);
        return false;
    }
    if (extra_count != 0) {
        xbits_norm_set_error(err, err_size, "normalization snapshot changed size while reading");
        close(fd);
        return false;
    }
    if (close(fd) != 0) {
        xbits_norm_set_error(err, err_size, "close(%s): %s", path, strerror(errno));
        return false;
    }
    buffer[target] = '\0';
    *exists = true;
    *out_len = target;
    return true;
}

static bool xbits_norm_parse_bool_line(
        const char *line,
        size_t line_len,
        const char *key,
        bool *value,
        char *err,
        size_t err_size) {
    size_t key_len = strlen(key);
    if (line_len < key_len + 1 || memcmp(line, key, key_len) != 0 || line[key_len] != '=') {
        xbits_norm_set_error(err, err_size, "normalization snapshot %s line is invalid", key);
        return false;
    }
    const char *raw = line + key_len + 1;
    size_t raw_len = line_len - key_len - 1;
    if (raw_len == 4 && memcmp(raw, "true", 4) == 0) {
        *value = true;
        return true;
    }
    if (raw_len == 5 && memcmp(raw, "false", 5) == 0) {
        *value = false;
        return true;
    }
    xbits_norm_set_error(err, err_size, "normalization snapshot %s must be true or false", key);
    return false;
}

static bool xbits_norm_parse_blocks_line(
        const char *line,
        size_t line_len,
        unsigned int *value,
        char *err,
        size_t err_size) {
    static const char key[] = "tls_max_blocks";
    size_t key_len = sizeof(key) - 1;
    if (line_len < key_len + 2 || memcmp(line, key, key_len) != 0 || line[key_len] != '=') {
        xbits_norm_set_error(err, err_size, "normalization snapshot tls_max_blocks line is invalid");
        return false;
    }
    const char *raw = line + key_len + 1;
    size_t raw_len = line_len - key_len - 1;
    if (raw_len == 0 || raw_len > 3 || (raw_len > 1 && raw[0] == '0')) {
        xbits_norm_set_error(err, err_size, "normalization snapshot tls_max_blocks must be canonical decimal");
        return false;
    }
    unsigned int parsed = 0;
    for (size_t i = 0; i < raw_len; i++) {
        if (raw[i] < '0' || raw[i] > '9') {
            xbits_norm_set_error(err, err_size, "normalization snapshot tls_max_blocks must be canonical decimal");
            return false;
        }
        parsed = parsed * 10u + (unsigned int)(raw[i] - '0');
    }
    if (parsed > XBITS_NORM_MAX_TLS_BLOCKS) {
        xbits_norm_set_error(err, err_size, "normalization snapshot tls_max_blocks must be between 0 and %u", XBITS_NORM_MAX_TLS_BLOCKS);
        return false;
    }
    *value = parsed;
    return true;
}

static bool xbits_norm_decode(
        const char *raw,
        size_t raw_len,
        struct xbits_norm_config *out,
        char *err,
        size_t err_size) {
    if (raw_len == 0 || raw_len > XBITS_NORM_MAX_BYTES) {
        xbits_norm_set_error(err, err_size, "normalization snapshot size must be between 1 and %d bytes", XBITS_NORM_MAX_BYTES);
        return false;
    }
    if (raw[raw_len - 1] != '\n') {
        xbits_norm_set_error(err, err_size, "normalization snapshot must end with LF");
        return false;
    }
    if (memchr(raw, '\r', raw_len) != NULL || memchr(raw, '\0', raw_len) != NULL) {
        xbits_norm_set_error(err, err_size, "normalization snapshot contains forbidden characters");
        return false;
    }

    const char *lines[5];
    size_t lengths[5];
    const char *cursor = raw;
    size_t remaining = raw_len;
    for (size_t i = 0; i < 5; i++) {
        const char *newline = memchr(cursor, '\n', remaining);
        if (newline == NULL) {
            xbits_norm_set_error(err, err_size, "normalization snapshot must contain exactly five lines");
            return false;
        }
        lines[i] = cursor;
        lengths[i] = (size_t)(newline - cursor);
        cursor = newline + 1;
        remaining -= lengths[i] + 1;
    }
    if (remaining != 0) {
        xbits_norm_set_error(err, err_size, "normalization snapshot must contain exactly five lines");
        return false;
    }

    static const char schema_line[] = "schema=" XBITS_NORM_SCHEMA;
    if (lengths[0] != sizeof(schema_line) - 1 || memcmp(lines[0], schema_line, lengths[0]) != 0) {
        xbits_norm_set_error(err, err_size, "normalization snapshot schema is invalid");
        return false;
    }
    bool ja3s = false;
    bool ja4c = false;
    unsigned int blocks = 0;
    if (!xbits_norm_parse_bool_line(lines[1], lengths[1], "ja3s_fingerprint_enabled", &ja3s, err, err_size) ||
        !xbits_norm_parse_bool_line(lines[2], lengths[2], "ja4c_fingerprint_enabled", &ja4c, err, err_size) ||
        !xbits_norm_parse_blocks_line(lines[3], lengths[3], &blocks, err, err_size)) {
        return false;
    }

    static const char hash_key[] = "config_sha256=";
    size_t hash_key_len = sizeof(hash_key) - 1;
    if (lengths[4] != hash_key_len + 64 || memcmp(lines[4], hash_key, hash_key_len) != 0) {
        xbits_norm_set_error(err, err_size, "normalization snapshot config_sha256 line is invalid");
        return false;
    }
    for (size_t i = 0; i < 64; i++) {
        char c = lines[4][hash_key_len + i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            xbits_norm_set_error(err, err_size, "normalization snapshot config_sha256 must be 64 lowercase hex characters");
            return false;
        }
    }
    size_t prefix_len = (size_t)(lines[4] - raw);
    char computed[65];
    xbits_sha256_hex(raw, prefix_len, computed);
    if (memcmp(computed, lines[4] + hash_key_len, 64) != 0) {
        xbits_norm_set_error(err, err_size, "normalization snapshot config_sha256 does not match its content");
        return false;
    }

    out->present = true;
    out->ja3s_fingerprint_enabled = ja3s;
    out->ja4c_fingerprint_enabled = ja4c;
    out->tls_max_blocks = blocks;
    memcpy(out->config_sha256, computed, 65);
    return true;
}

static bool xbits_norm_load(
        const char *path,
        struct xbits_norm_config *out,
        char *err,
        size_t err_size) {
    if (out == NULL) {
        xbits_norm_set_error(err, err_size, "normalization output is required");
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->ja3s_fingerprint_enabled = true;
    out->ja4c_fingerprint_enabled = true;
    out->tls_max_blocks = 0;

    if (!xbits_norm_validate_path(path, err, err_size)) {
        return false;
    }
    char buffer[XBITS_NORM_MAX_BYTES + 1];
    size_t length = 0;
    bool exists = false;
    if (!xbits_norm_read_regular_file(path, buffer, sizeof(buffer), &length, &exists, err, err_size)) {
        return false;
    }
    if (!exists) {
        return true;
    }
    return xbits_norm_decode(buffer, length, out, err, err_size);
}

static bool xbits_norm_write_all(int fd, const char *data, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t count = write(fd, data + offset, length - offset);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (count == 0) {
            errno = EIO;
            return false;
        }
        offset += (size_t)count;
    }
    return true;
}

static bool xbits_norm_write_receipt(
        const char *path,
        const struct xbits_norm_config *config,
        const char *exporter_config_sha256,
        char *err,
        size_t err_size) {
    if (path == NULL || config == NULL || !config->present || exporter_config_sha256 == NULL ||
        strlen(exporter_config_sha256) != 64 || strlen(config->config_sha256) != 64) {
        xbits_norm_set_error(err, err_size, "normalization receipt arguments are invalid");
        return false;
    }
    if (!xbits_norm_validate_path(path, err, err_size)) {
        return false;
    }
    for (size_t i = 0; i < 64; i++) {
        char c = exporter_config_sha256[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            xbits_norm_set_error(err, err_size, "exporter configuration SHA-256 must be 64 lowercase hex characters");
            return false;
        }
    }
    char payload[XBITS_NORM_MAX_BYTES + 1];
    int written = snprintf(
        payload,
        sizeof(payload),
        "{\"schema\":\"%s\",\"ja3s_fingerprint_enabled\":%s,\"ja4c_fingerprint_enabled\":%s,"
        "\"tls_max_blocks\":%u,\"config_sha256\":\"%s\",\"exporter_config_sha256\":\"%s\"}\n",
        XBITS_NORM_RECEIPT_SCHEMA,
        config->ja3s_fingerprint_enabled ? "true" : "false",
        config->ja4c_fingerprint_enabled ? "true" : "false",
        config->tls_max_blocks,
        config->config_sha256,
        exporter_config_sha256);
    if (written < 0 || (size_t)written >= sizeof(payload)) {
        xbits_norm_set_error(err, err_size, "normalization receipt exceeds %d bytes", XBITS_NORM_MAX_BYTES);
        return false;
    }
    if (!xbits_norm_ensure_parent_dir(path)) {
        xbits_norm_set_error(err, err_size, "cannot create normalization receipt directory: %s", strerror(errno));
        return false;
    }

    char temporary[XBITS_NORM_MAX_PATH + 32];
    int template_len = snprintf(temporary, sizeof(temporary), "%s.tmp.XXXXXX", path);
    if (template_len < 0 || (size_t)template_len >= sizeof(temporary)) {
        xbits_norm_set_error(err, err_size, "normalization receipt path is too long");
        return false;
    }
    int fd = mkstemp(temporary);
    if (fd < 0) {
        xbits_norm_set_error(err, err_size, "create temporary receipt: %s", strerror(errno));
        return false;
    }
    bool keep = false;
    if (fchmod(fd, 0644) != 0) {
        xbits_norm_set_error(err, err_size, "chmod temporary receipt: %s", strerror(errno));
        goto cleanup;
    }
    if (!xbits_norm_write_all(fd, payload, (size_t)written)) {
        xbits_norm_set_error(err, err_size, "write temporary receipt: %s", strerror(errno));
        goto cleanup;
    }
    if (fsync(fd) != 0) {
        xbits_norm_set_error(err, err_size, "fsync temporary receipt: %s", strerror(errno));
        goto cleanup;
    }
    if (close(fd) != 0) {
        fd = -1;
        xbits_norm_set_error(err, err_size, "close temporary receipt: %s", strerror(errno));
        goto cleanup;
    }
    fd = -1;
    if (!xbits_norm_validate_path(path, err, err_size)) {
        goto cleanup;
    }
    if (rename(temporary, path) != 0) {
        xbits_norm_set_error(err, err_size, "rename temporary receipt: %s", strerror(errno));
        goto cleanup;
    }
    keep = true;

cleanup:
    if (fd >= 0) {
        close(fd);
    }
    if (!keep) {
        unlink(temporary);
    }
    return keep;
}

#endif
