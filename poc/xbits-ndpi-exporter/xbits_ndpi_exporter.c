/*
 * xbits-ndpi-exporter: first-party libndpi flow-hint exporter.
 *
 * Production path:
 *   - links libndpi and emits one JSON flow hint per completed/closed flow
 *     directly to a non-blocking AF_UNIX socket using length_prefix_u32be
 *     framing (4-byte unsigned big-endian length + exactly N payload bytes);
 *   - bounded in-process FIFO (default 4 MiB / 2048 items), tail-drops on
 *     queue_full/disconnected/write_error/oversize and never blocks packet
 *     processing;
 *   - no file output path, no ndpiReader -k/-K JSON file, no FIFO transport,
 *     no local disk fallback;
 *   - read-only status socket (/run/xbits/status/ndpi-<instance_id>.sock)
 *     speaking xbits.source_status.v1 with no payload;
 *   - hint/observation only (confidence enum + confidence_code); never a
 *     finding/alert and never authoritative over Zeek/Suricata.
 */

#define _GNU_SOURCE
#if defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wformat-truncation"
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <ndpi_api.h>
#include <ndpi_main.h>
#include <ndpi_typedefs.h>
#include <pcap.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "xbits_flow_lifecycle.h"
#include "xbits_normalization.h"
#include "xbits_sha256.h"

#define XBITS_EXPORTER_VERSION "0.1.0"
#define XBITS_NDPI_VERSION "6.0.0"
#define XBITS_MAX_PAYLOAD_BYTES 8388608ULL
#define XBITS_MAX_FRAME_BYTES 33554432ULL
#define XBITS_DEFAULT_QUEUE_BYTES 4194304ULL
#define XBITS_DEFAULT_QUEUE_ITEMS 2048ULL
#define XBITS_MAX_PATH 512
#define XBITS_FLOW_BUCKETS 4096
#define XBITS_DEFAULT_FLOW_IDLE_MS 300000ULL

enum xbits_drop_reason {
    XBITS_DROP_DISCONNECTED = 0,
    XBITS_DROP_QUEUE_FULL,
    XBITS_DROP_WRITE_ERROR,
    XBITS_DROP_OVERSIZE,
    XBITS_DROP_REASON_COUNT
};

static const char *const xbits_drop_reason_names[XBITS_DROP_REASON_COUNT] = {
    "disconnected",
    "queue_full",
    "write_error",
    "oversize",
};

static bool xbits_validate_instance_id(const char *id, char *err, size_t err_size);
static bool xbits_peer_uid_matches(int fd, uint64_t expected_uid, char *err, size_t err_size);
static int xbits_connect_data_socket(const char *path, uint64_t expected_uid);

struct xbits_counters {
    uint64_t flows_seen;
    uint64_t sent_total;
    uint64_t dropped_total;
    uint64_t dropped_by_reason[XBITS_DROP_REASON_COUNT];
    uint64_t queue_depth;
    uint64_t queue_bytes;
};

struct xbits_config {
    char probe_id[128];
    char iface[64];
    char instance_id[128];
    char capture_point_id[128];
    char socket_dir[XBITS_MAX_PATH];
    char data_socket_path[XBITS_MAX_PATH];
    char status_socket_path[XBITS_MAX_PATH];
    char normalization_config_path[XBITS_MAX_PATH];
    char normalization_receipt_path[XBITS_MAX_PATH];
    char pcap_path[XBITS_MAX_PATH];
    char capture_iface[64];
    char ndpi_version[128];
    char ndpi_binary_sha256[65];
    char ndpi_config_sha256[65];
    char exporter_version[64];
    char exporter_binary_sha256[65];
    char exporter_config_sha256[65];
    char license_mode[64];
    char license_sha256[65];
    char risk_bitmap_version[128];
    char model_version[128];
    uint64_t queue_max_bytes;
    uint64_t queue_max_items;
    uint64_t flow_idle_ms;
    double hold_seconds;
    bool have_pcap;
    int64_t gateway_uid;
};

struct xbits_frame {
    uint8_t *data;
    size_t length;
    size_t offset;
    struct xbits_frame *next;
};

struct xbits_flow_key {
    uint8_t version;
    uint8_t proto;
    uint16_t a_port;
    uint16_t b_port;
    uint8_t a[16];
    uint8_t b[16];
};

struct xbits_flow {
    struct xbits_flow *next;
    struct xbits_flow_key key;
    uint32_t flow_id;
    uint8_t version;
    uint8_t src[16];
    uint8_t dst[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t l4_proto;
    uint64_t first_seen_ms;
    uint64_t last_seen_ms;
    uint64_t closed_at_ms;
    struct xbits_tcp_lifecycle tcp_lifecycle;
    uint8_t src_payload_seen;
    uint8_t dst_payload_seen;
    uint64_t src_packets;
    uint64_t dst_packets;
    uint64_t src_bytes;
    uint64_t dst_bytes;
    uint64_t iat_min_ms;
    uint64_t iat_max_ms;
    uint64_t iat_sum_ms;
    uint64_t iat_count;
    uint64_t pktlen_min;
    uint64_t pktlen_max;
    uint64_t pktlen_sum;
    uint64_t pktlen_count;
    uint64_t last_packet_ms;
    uint8_t has_last_packet_ms;
    uint8_t closed;
    uint8_t emitted;
    uint8_t saw_syn;
    struct ndpi_flow_struct *ndpi_flow;
    ndpi_protocol detected;
};

struct xbits_exporter {
    struct xbits_config config;
    struct ndpi_detection_module_struct *ndpi_str;
    int data_fd;
    int status_fd;
    uint32_t next_flow_id;
    uint64_t epoch_ms;
    uint64_t gateway_uid;
    gid_t status_gid;
    gid_t data_gid;
    int datalink;
    struct xbits_frame *queue_head;
    struct xbits_frame *queue_tail;
    struct xbits_flow *buckets[XBITS_FLOW_BUCKETS];
    struct xbits_counters counters;
};

static volatile sig_atomic_t g_stop_requested = 0;

/* Set only while a live capture handle is open (and cleared again before
 * pcap_close), so the async-signal handler can interrupt a blocked
 * pcap_next_ex() without ever touching a closed handle. pcap_breakloop() is
 * documented as safe to call from a signal handler: it only sets a flag on the
 * handle and wakes a Linux interface read blocked in poll(2). An idle link
 * otherwise never returns from pcap_next_ex() and SIGTERM only surfaces after
 * Docker's 10 s grace period expires (SIGKILL/exit 137). */
static pcap_t *volatile g_signal_pcap = NULL;

static void xbits_signal_handler(int signum) {
    pcap_t *handle = g_signal_pcap;
    (void)signum;
    g_stop_requested = 1;
    if (handle != NULL) {
        pcap_breakloop(handle);
    }
}

/* ------------------------------------------------------------------------- */
/* Growable string buffer and JSON helpers                                   */
/* ------------------------------------------------------------------------- */

struct xbits_buf {
    char *data;
    size_t len;
    size_t cap;
};

static bool xbits_buf_reserve(struct xbits_buf *buf, size_t extra) {
    if (buf->len + extra + 1 <= buf->cap) {
        return true;
    }
    size_t cap = buf->cap ? buf->cap : 512;
    while (cap < buf->len + extra + 1) {
        cap *= 2;
    }
    char *next = realloc(buf->data, cap);
    if (next == NULL) {
        return false;
    }
    buf->data = next;
    buf->cap = cap;
    return true;
}

static bool xbits_buf_append(struct xbits_buf *buf, const char *text, size_t len) {
    if (!xbits_buf_reserve(buf, len)) {
        return false;
    }
    memcpy(buf->data + buf->len, text, len);
    buf->len += len;
    buf->data[buf->len] = '\0';
    return true;
}

static bool xbits_buf_appendf(struct xbits_buf *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    va_list copy;
    va_copy(copy, ap);
    int needed = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (needed < 0) {
        va_end(ap);
        return false;
    }
    if (!xbits_buf_reserve(buf, (size_t)needed)) {
        va_end(ap);
        return false;
    }
    vsnprintf(buf->data + buf->len, buf->cap - buf->len, fmt, ap);
    buf->len += (size_t)needed;
    va_end(ap);
    return true;
}

static bool xbits_buf_append_json_string(struct xbits_buf *buf, const char *value) {
    if (!xbits_buf_append(buf, "\"", 1)) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)(value ? value : ""); *p; p++) {
        switch (*p) {
            case '"': if (!xbits_buf_append(buf, "\\\"", 2)) return false; break;
            case '\\': if (!xbits_buf_append(buf, "\\\\", 2)) return false; break;
            case '\b': if (!xbits_buf_append(buf, "\\b", 2)) return false; break;
            case '\f': if (!xbits_buf_append(buf, "\\f", 2)) return false; break;
            case '\n': if (!xbits_buf_append(buf, "\\n", 2)) return false; break;
            case '\r': if (!xbits_buf_append(buf, "\\r", 2)) return false; break;
            case '\t': if (!xbits_buf_append(buf, "\\t", 2)) return false; break;
            default:
                if (*p < 0x20) {
                    char esc[8];
                    snprintf(esc, sizeof(esc), "\\u%04x", *p);
                    if (!xbits_buf_append(buf, esc, 6)) return false;
                } else if (!xbits_buf_append(buf, (const char *)p, 1)) {
                    return false;
                }
                break;
        }
    }
    return xbits_buf_append(buf, "\"", 1);
}

#define XBITS_APPEND_LIT(buf, lit) xbits_buf_append((buf), (lit), sizeof(lit) - 1)

/* ------------------------------------------------------------------------- */
/* Filesystem / socket helpers                                               */
/* ------------------------------------------------------------------------- */

static bool xbits_mkdir_p(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return true;
    }
    char tmp[XBITS_MAX_PATH];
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

static bool xbits_ensure_parent_dir(const char *path) {
    char dir[XBITS_MAX_PATH];
    if (strlen(path) >= sizeof(dir)) {
        return false;
    }
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash == NULL || slash == dir) {
        return true;
    }
    *slash = '\0';
    return xbits_mkdir_p(dir);
}

static bool xbits_prefix_ci(const char *value, const char *prefix) {
    if (value == NULL || prefix == NULL) {
        return false;
    }
    while (*prefix != '\0') {
        if (*value == '\0') {
            return false;
        }
        char a = *value++;
        char b = *prefix++;
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) {
            return false;
        }
    }
    return true;
}

static bool xbits_validate_instance_id(const char *id, char *err, size_t err_size) {
    if (id == NULL || id[0] == '\0') {
        snprintf(err, err_size, "instance_id must not be empty");
        return false;
    }
    size_t len = strlen(id);
    if (len > 64) {
        snprintf(err, err_size, "instance_id is too long (max 64 bytes)");
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) {
            snprintf(err, err_size, "instance_id contains invalid character; allowed [A-Za-z0-9._-]");
            return false;
        }
    }
    unsigned char first = (unsigned char)id[0];
    if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') ||
          (first >= '0' && first <= '9'))) {
        snprintf(err, err_size, "instance_id must start with an alphanumeric character");
        return false;
    }
    if (strstr(id, "..") != NULL) {
        snprintf(err, err_size, "instance_id must not contain '..'");
        return false;
    }
    if (xbits_prefix_ci(id, "ndpi-") || xbits_prefix_ci(id, "ndpi_") ||
        xbits_prefix_ci(id, "ndpi.") || (len == 4 && xbits_prefix_ci(id, "ndpi"))) {
        snprintf(err, err_size, "instance_id must not carry the engine prefix 'ndpi'");
        return false;
    }
    return true;
}

static bool xbits_peer_uid_matches(int fd, uint64_t expected_uid, char *err, size_t err_size) {
    struct ucred cred;
    socklen_t cred_len = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0) {
        snprintf(err, err_size, "getsockopt(SO_PEERCRED) failed: %s", strerror(errno));
        return false;
    }
    if ((uint64_t)cred.uid != expected_uid) {
        snprintf(err, err_size, "SO_PEERCRED UID mismatch: expected %llu, got %u",
                 (unsigned long long)expected_uid, (unsigned int)cred.uid);
        return false;
    }
    return true;
}

static int xbits_connect_data_socket(const char *path, uint64_t expected_uid) {
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode) || (st.st_mode & 0777) != 0660) {
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(address.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(address.sun_path, path, strlen(path) + 1);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    char err[256];
    if (!xbits_peer_uid_matches(fd, expected_uid, err, sizeof(err))) {
        close(fd);
        return -1;
    }
    return fd;
}

static void xbits_close_data_socket(struct xbits_exporter *exporter) {
    if (exporter->data_fd >= 0) {
        close(exporter->data_fd);
        exporter->data_fd = -1;
    }
}

/* ------------------------------------------------------------------------- */
/* Bounded in-process queue + non-blocking length_prefix_u32be sender        */
/* ------------------------------------------------------------------------- */

static void xbits_record_drop(struct xbits_exporter *exporter, enum xbits_drop_reason reason) {
    exporter->counters.dropped_total++;
    exporter->counters.dropped_by_reason[reason]++;
}

static void xbits_queue_pop(struct xbits_exporter *exporter) {
    struct xbits_frame *item = exporter->queue_head;
    if (item == NULL) {
        return;
    }
    exporter->queue_head = item->next;
    if (exporter->queue_head == NULL) {
        exporter->queue_tail = NULL;
    }
    exporter->counters.queue_depth--;
    exporter->counters.queue_bytes -= (uint64_t)item->length;
    free(item->data);
    free(item);
}

static void xbits_queue_drop_all(struct xbits_exporter *exporter, enum xbits_drop_reason reason) {
    while (exporter->queue_head != NULL) {
        xbits_record_drop(exporter, reason);
        xbits_queue_pop(exporter);
    }
}

static void xbits_flush_nonblocking(struct xbits_exporter *exporter) {
    if (exporter->queue_head == NULL) {
        return;
    }
    if (exporter->data_fd < 0) {
        exporter->data_fd = xbits_connect_data_socket(exporter->config.data_socket_path, exporter->gateway_uid);
        if (exporter->data_fd < 0) {
            xbits_queue_drop_all(exporter, XBITS_DROP_DISCONNECTED);
            return;
        }
    }
    while (exporter->queue_head != NULL) {
        struct xbits_frame *item = exporter->queue_head;
        const uint8_t *ptr = item->data + item->offset;
        size_t remaining = item->length - item->offset;
        ssize_t sent = send(exporter->data_fd, ptr, remaining, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return; /* keep bounded queue; never block packet processing */
            }
            xbits_queue_drop_all(exporter, XBITS_DROP_WRITE_ERROR);
            xbits_close_data_socket(exporter);
            return;
        }
        if (sent == 0) {
            xbits_queue_drop_all(exporter, XBITS_DROP_WRITE_ERROR);
            xbits_close_data_socket(exporter);
            return;
        }
        item->offset += (size_t)sent;
        if (item->offset == item->length) {
            xbits_queue_pop(exporter);
            exporter->counters.sent_total++;
        }
    }
}

static void xbits_offer_payload(struct xbits_exporter *exporter, const char *payload, size_t payload_length) {
    if ((uint64_t)payload_length > XBITS_MAX_PAYLOAD_BYTES) {
        xbits_record_drop(exporter, XBITS_DROP_OVERSIZE);
        return;
    }
    size_t frame_length = 4 + payload_length;
    if ((uint64_t)frame_length > XBITS_MAX_FRAME_BYTES) {
        xbits_record_drop(exporter, XBITS_DROP_OVERSIZE);
        return;
    }
    if (exporter->counters.queue_depth + 1 > exporter->config.queue_max_items ||
        exporter->counters.queue_bytes + (uint64_t)frame_length > exporter->config.queue_max_bytes) {
        xbits_record_drop(exporter, XBITS_DROP_QUEUE_FULL);
        return;
    }
    if (exporter->data_fd < 0) {
        exporter->data_fd = xbits_connect_data_socket(exporter->config.data_socket_path, exporter->gateway_uid);
        if (exporter->data_fd < 0) {
            xbits_record_drop(exporter, XBITS_DROP_DISCONNECTED);
            return;
        }
    }
    uint8_t *frame = malloc(frame_length);
    struct xbits_frame *item = calloc(1, sizeof(*item));
    if (frame == NULL || item == NULL) {
        free(frame);
        free(item);
        xbits_record_drop(exporter, XBITS_DROP_QUEUE_FULL);
        return;
    }
    uint32_t be_length = htonl((uint32_t)payload_length);
    memcpy(frame, &be_length, 4);
    memcpy(frame + 4, payload, payload_length);
    item->data = frame;
    item->length = frame_length;
    item->offset = 0;
    if (exporter->queue_tail == NULL) {
        exporter->queue_head = item;
        exporter->queue_tail = item;
    } else {
        exporter->queue_tail->next = item;
        exporter->queue_tail = item;
    }
    exporter->counters.queue_depth++;
    exporter->counters.queue_bytes += (uint64_t)frame_length;
    xbits_flush_nonblocking(exporter);
}

/* ------------------------------------------------------------------------- */
/* Read-only xbits.source_status.v1 status socket (no payload)               */
/* ------------------------------------------------------------------------- */

static int xbits_open_status_socket(struct xbits_exporter *exporter) {
    const char *path = exporter->config.status_socket_path;
    if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -1;
    }
    if (!xbits_ensure_parent_dir(path)) {
        return -1;
    }
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, path, strlen(path) + 1);
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    if (chown(path, (uid_t)-1, exporter->status_gid) != 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    if (chmod(path, 0660) != 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    if (listen(fd, 16) != 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    return fd;
}

static char *xbits_build_status_json(const struct xbits_exporter *exporter) {
    struct xbits_buf buf = {0};
    const struct xbits_counters *c = &exporter->counters;
    if (!XBITS_APPEND_LIT(&buf, "{\"schema\":\"xbits.source_status.v1\",\"source\":\"ndpi\",\"instance_id\":") ||
        !xbits_buf_append_json_string(&buf, exporter->config.instance_id) ||
        !XBITS_APPEND_LIT(&buf, ",\"probe_id\":") ||
        !xbits_buf_append_json_string(&buf, exporter->config.probe_id) ||
        !XBITS_APPEND_LIT(&buf, ",\"iface\":") ||
        !xbits_buf_append_json_string(&buf, exporter->config.iface) ||
        !xbits_buf_appendf(&buf,
            ",\"streams\":{\"hint\":{\"flows_seen\":%llu,\"sent_total\":%llu,"
            "\"dropped_total\":%llu,\"dropped_by_reason\":{",
            (unsigned long long)c->flows_seen,
            (unsigned long long)c->sent_total,
            (unsigned long long)c->dropped_total)) {
        free(buf.data);
        return NULL;
    }
    for (int i = 0; i < XBITS_DROP_REASON_COUNT; i++) {
        if (!xbits_buf_appendf(&buf, "%s\"%s\":%llu", i == 0 ? "" : ",",
                               xbits_drop_reason_names[i],
                               (unsigned long long)c->dropped_by_reason[i])) {
            free(buf.data);
            return NULL;
        }
    }
    if (!xbits_buf_appendf(&buf,
            "},\"queue_depth\":%llu,\"queue_bytes\":%llu}}}",
            (unsigned long long)c->queue_depth,
            (unsigned long long)c->queue_bytes)) {
        free(buf.data);
        return NULL;
    }
    return buf.data;
}

static void xbits_serve_status(struct xbits_exporter *exporter) {
    if (exporter->status_fd < 0) {
        return;
    }
    for (;;) {
        int client_fd = accept4(exporter->status_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            return;
        }
        char cred_err[256];
        if (!xbits_peer_uid_matches(client_fd, exporter->gateway_uid, cred_err, sizeof(cred_err))) {
            close(client_fd);
            continue;
        }
        /* Drain any optional request without blocking. */
        char discard[256];
        for (;;) {
            ssize_t got = recv(client_fd, discard, sizeof(discard), MSG_DONTWAIT);
            if (got <= 0) {
                break;
            }
        }
        char *body = xbits_build_status_json(exporter);
        if (body != NULL) {
            size_t offset = 0;
            size_t len = strlen(body);
            int attempts = 0;
            while (offset < len && attempts < 50) {
                ssize_t sent = send(client_fd, body + offset, len - offset, MSG_DONTWAIT | MSG_NOSIGNAL);
                if (sent > 0) {
                    offset += (size_t)sent;
                    continue;
                }
                if (sent < 0 && errno == EINTR) {
                    continue;
                }
                if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    struct timespec pause = {.tv_sec = 0, .tv_nsec = 2 * 1000 * 1000};
                    nanosleep(&pause, NULL);
                    attempts++;
                    continue;
                }
                break;
            }
            free(body);
        }
        close(client_fd);
    }
}

/* ------------------------------------------------------------------------- */
/* nDPI flow tracking and per-flow hint callback                             */
/* ------------------------------------------------------------------------- */

static uint64_t xbits_hash_key(const struct xbits_flow_key *key) {
    const uint8_t *bytes = (const uint8_t *)key;
    uint64_t hash = 1469598103934665603ULL;
    for (size_t i = 0; i < sizeof(*key); i++) {
        hash ^= bytes[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static const char *xbits_confidence_name(ndpi_confidence_t confidence, uint8_t *code) {
    *code = (uint8_t)confidence;
    switch (confidence) {
        case NDPI_CONFIDENCE_UNKNOWN: return "unknown";
        case NDPI_CONFIDENCE_MATCH_BY_PORT: return "match_by_port";
        case NDPI_CONFIDENCE_NBPF: return "nbpf";
        case NDPI_CONFIDENCE_DPI_PARTIAL: return "dpi_partial";
        case NDPI_CONFIDENCE_DPI_PARTIAL_CACHE: return "dpi_partial_cache";
        case NDPI_CONFIDENCE_DPI_CACHE: return "dpi_cache";
        case NDPI_CONFIDENCE_DPI: return "dpi";
        case NDPI_CONFIDENCE_MATCH_BY_IP: return "match_by_ip";
        case NDPI_CONFIDENCE_DPI_AGGRESSIVE: return "dpi_aggressive";
        case NDPI_CONFIDENCE_CUSTOM_RULE: return "custom_rule";
        default: return "unknown";
    }
}

static const char *xbits_proto_string(uint8_t l4_proto) {
    switch (l4_proto) {
        case IPPROTO_TCP: return "TCP";
        case IPPROTO_UDP: return "UDP";
        case IPPROTO_ICMP: return "ICMP";
        case IPPROTO_ICMPV6: return "ICMPV6";
        default: return "OTHER";
    }
}

static bool xbits_buf_append_opt_string(struct xbits_buf *buf, bool *first,
                                         const char *key, const char *value) {
    if (value == NULL || value[0] == '\0') {
        return true;
    }
    if (!xbits_buf_appendf(buf, "%s\"%s\":", *first ? "" : ",", key)) {
        return false;
    }
    if (!xbits_buf_append_json_string(buf, value)) {
        return false;
    }
    *first = false;
    return true;
}

static bool xbits_buf_append_csv_array(struct xbits_buf *buf, bool *first,
                                       const char *key, const char *csv) {
    if (csv == NULL || csv[0] == '\0') {
        return true;
    }
    if (!xbits_buf_appendf(buf, "%s\"%s\":[", *first ? "" : ",", key)) {
        return false;
    }
    const char *scan = csv;
    bool first_item = true;
    while (*scan) {
        while (*scan == ',' || *scan == ' ') scan++;
        if (*scan == '\0') break;
        const char *start = scan;
        while (*scan && *scan != ',') scan++;
        size_t len = (size_t)(scan - start);
        while (len > 0 && start[len - 1] == ' ') len--;
        if (len > 0) {
            char item[256];
            if (len >= sizeof(item)) len = sizeof(item) - 1;
            memcpy(item, start, len);
            item[len] = '\0';
            if (!xbits_buf_appendf(buf, "%s", first_item ? "" : ",") ||
                !xbits_buf_append_json_string(buf, item)) {
                return false;
            }
            first_item = false;
        }
        if (*scan == ',') scan++;
    }
    if (!xbits_buf_append(buf, "]", 1)) {
        return false;
    }
    *first = false;
    return true;
}

static const char *xbits_severity_upper(ndpi_risk_severity severity) {
    switch (severity) {
        case NDPI_RISK_LOW: return "LOW";
        case NDPI_RISK_MEDIUM: return "MEDIUM";
        case NDPI_RISK_HIGH: return "HIGH";
        case NDPI_RISK_SEVERE: return "SEVERE";
        case NDPI_RISK_CRITICAL: return "CRITICAL";
        case NDPI_RISK_EMERGENCY: return "EMERGENCY";
        default: return "UNKNOWN";
    }
}

static void xbits_format_utc_ns(char *out, size_t out_len) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    struct tm tm_value;
    gmtime_r(&now.tv_sec, &tm_value);
    strftime(out, out_len, "%Y-%m-%dT%H:%M:%S", &tm_value);
    size_t used = strlen(out);
    snprintf(out + used, out_len - used, ".%09ldZ", (long)now.tv_nsec);
}

static bool xbits_append_tls_quic_json(struct xbits_exporter *exporter,
                                       struct xbits_buf *buf,
                                       const struct xbits_flow *flow,
                                       ndpi_protocol final) {
    const struct ndpi_flow_struct *nf = flow->ndpi_flow;
    if (nf == NULL) {
        return true;
    }
    bool is_tls = final.proto.app_protocol == NDPI_PROTOCOL_TLS ||
                  final.proto.master_protocol == NDPI_PROTOCOL_TLS ||
                  final.proto.app_protocol == NDPI_PROTOCOL_QUIC ||
                  final.proto.master_protocol == NDPI_PROTOCOL_QUIC ||
                  nf->protos.tls_quic.ssl_version != 0 ||
                  nf->protos.tls_quic.quic_version != 0;
    if (!is_tls) {
        return true;
    }
    if (final.proto.app_protocol == NDPI_PROTOCOL_QUIC ||
        final.proto.master_protocol == NDPI_PROTOCOL_QUIC ||
        nf->protos.tls_quic.quic_version != 0) {
        char quic_version[32] = "Unknown";
        if (nf->protos.tls_quic.quic_version != 0) {
            ndpi_quic_version2str(quic_version, sizeof(quic_version), nf->protos.tls_quic.quic_version);
        }
        if (!XBITS_APPEND_LIT(buf, ",\"quic\":{\"version\":") ||
            !xbits_buf_append_json_string(buf, quic_version) ||
            !XBITS_APPEND_LIT(buf, "}")) {
            return false;
        }
    }
    if (nf->protos.tls_quic.ssl_version == 0 &&
        nf->protos.tls_quic.server_names == NULL &&
        nf->protos.tls_quic.ja3_server[0] == '\0' &&
        nf->protos.tls_quic.ja4_client[0] == '\0' &&
        nf->protos.tls_quic.subjectDN == NULL &&
        nf->protos.tls_quic.issuerDN == NULL) {
        return true;
    }
    if (!XBITS_APPEND_LIT(buf, ",\"tls\":{")) {
        return false;
    }
    bool first = true;
    if (nf->protos.tls_quic.ssl_version != 0) {
        char version[32];
        uint8_t unknown_tls_version = 0;
        ndpi_ssl_version2str(version, sizeof(version), nf->protos.tls_quic.ssl_version, &unknown_tls_version);
        if (!unknown_tls_version && !xbits_buf_append_opt_string(buf, &first, "version", version)) {
            return false;
        }
    }
    if (!xbits_buf_append_opt_string(buf, &first, "sni", nf->protos.tls_quic.server_names)) return false;
    if (!xbits_buf_append_csv_array(buf, &first, "supported_versions", nf->protos.tls_quic.tls_supported_versions)) return false;
    if (!xbits_buf_append_csv_array(buf, &first, "advertised_alpns", nf->protos.tls_quic.advertised_alpns)) return false;
    if (!xbits_buf_append_opt_string(buf, &first, "negotiated_alpn", nf->protos.tls_quic.negotiated_alpn)) return false;
    if (nf->protos.tls_quic.server_cipher != 0) {
        char unknown_cipher[8];
        const char *cipher = ndpi_cipher2str(nf->protos.tls_quic.server_cipher, unknown_cipher);
        if (!xbits_buf_append_opt_string(buf, &first, "cipher", cipher)) return false;
    }
    if (!first) {
        if (!XBITS_APPEND_LIT(buf, ",")) return false;
    }
    if (!xbits_buf_appendf(buf, "\"unsafe_cipher\":%u", (unsigned int)nf->protos.tls_quic.server_unsafe_cipher)) {
        return false;
    }
    first = false;
    bool has_cert = nf->protos.tls_quic.subjectDN != NULL ||
                    nf->protos.tls_quic.issuerDN != NULL ||
                    nf->protos.tls_quic.notBefore != 0 ||
                    nf->protos.tls_quic.notAfter != 0 ||
                    nf->protos.tls_quic.sha1_certificate_fingerprint[0] != '\0';
    if (has_cert) {
        if (!XBITS_APPEND_LIT(buf, ",\"cert\":{")) return false;
        bool cert_first = true;
        if (!xbits_buf_append_opt_string(buf, &cert_first, "subject", nf->protos.tls_quic.subjectDN)) return false;
        if (!xbits_buf_append_opt_string(buf, &cert_first, "issuer", nf->protos.tls_quic.issuerDN)) return false;
        if (nf->protos.tls_quic.notBefore != 0) {
            time_t value = (time_t)nf->protos.tls_quic.notBefore;
            struct tm tm_value;
            char stamp[40];
            if (ndpi_gmtime_r(&value, &tm_value) != NULL) {
                strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &tm_value);
                if (!xbits_buf_append_opt_string(buf, &cert_first, "not_before", stamp)) return false;
            }
        }
        if (nf->protos.tls_quic.notAfter != 0) {
            time_t value = (time_t)nf->protos.tls_quic.notAfter;
            struct tm tm_value;
            char stamp[40];
            if (ndpi_gmtime_r(&value, &tm_value) != NULL) {
                strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &tm_value);
                if (!xbits_buf_append_opt_string(buf, &cert_first, "not_after", stamp)) return false;
            }
        }
        if (nf->protos.tls_quic.sha1_certificate_fingerprint[0] != '\0') {
            char fp[80];
            size_t offset = 0;
            fp[0] = '\0';
            for (int i = 0; i < 20; i++) {
                int written = snprintf(fp + offset, sizeof(fp) - offset, "%s%02X", i > 0 ? ":" : "",
                                       nf->protos.tls_quic.sha1_certificate_fingerprint[i] & 0xFF);
                if (written <= 0) break;
                offset += (size_t)written;
            }
            if (!xbits_buf_append_opt_string(buf, &cert_first, "sha1_fingerprint", fp)) return false;
        }
        if (!XBITS_APPEND_LIT(buf, "}")) return false;
    }
    if (!xbits_buf_append_opt_string(buf, &first, "ja3s", nf->protos.tls_quic.ja3_server)) return false;
    if (!xbits_buf_append_opt_string(buf, &first, "ja4", nf->protos.tls_quic.ja4_client)) return false;
    if (!XBITS_APPEND_LIT(buf, "}")) return false;
    (void)exporter;
    return true;
}

static char *xbits_serialize_flow_hint(struct xbits_exporter *exporter,
                                       const struct xbits_flow *flow,
                                       size_t *out_length) {
    /* Giveup is the single finalization source: never fall back to the last
     * per-packet detection result. Read confidence after giveup so all derived
     * fields describe the same final classification. Unknown/unclassified
     * flows force every derived field to Unknown/Unspecified/Unrated/false
     * with no TLS/QUIC extension from stale partial state. */
    ndpi_protocol final = ndpi_detection_giveup(exporter->ndpi_str, flow->ndpi_flow);
    uint16_t proto_id = final.proto.app_protocol ? final.proto.app_protocol : final.proto.master_protocol;
    ndpi_confidence_t confidence_enum = flow->ndpi_flow->confidence;
    bool classification_unknown = xbits_classification_is_unknown(
        proto_id, final.state == NDPI_STATE_CLASSIFIED,
        confidence_enum == NDPI_CONFIDENCE_UNKNOWN);
    if (classification_unknown) {
        proto_id = 0;
        confidence_enum = NDPI_CONFIDENCE_UNKNOWN;
    }
    const char *application = "Unknown";
    if (!classification_unknown && proto_id != 0) {
        const char *name = ndpi_get_proto_name(exporter->ndpi_str, proto_id);
        if (name != NULL && name[0] != '\0') {
            application = name;
        }
    }
    uint16_t master_id = classification_unknown ? 0 : final.proto.master_protocol;
    const char *master_protocol = ndpi_get_proto_name(exporter->ndpi_str, master_id);
    if (classification_unknown || master_protocol == NULL || master_protocol[0] == '\0') {
        master_protocol = "Unknown";
    }
    uint16_t port_id = flow->ndpi_flow->guessed_protocol_id;
    const char *protocol_by_port = ndpi_get_proto_name(exporter->ndpi_str, port_id);
    if (protocol_by_port == NULL || protocol_by_port[0] == '\0') {
        protocol_by_port = "Unknown";
    }
    const char *category = classification_unknown
        ? "Unspecified"
        : ndpi_category_get_name(exporter->ndpi_str, final.category);
    if (category == NULL || category[0] == '\0') {
        category = "Unspecified";
    }
    const char *breed = classification_unknown
        ? "Unrated"
        : ndpi_get_proto_breed_name(final.breed);
    if (breed == NULL || breed[0] == '\0') {
        breed = "Unrated";
    }
    uint8_t confidence_code = 0;
    const char *confidence = xbits_confidence_name(confidence_enum, &confidence_code);
    bool encrypted = !classification_unknown && proto_id != 0 &&
                     ndpi_is_encrypted_proto(exporter->ndpi_str, final.proto) ? true : false;

    char src_ip[INET6_ADDRSTRLEN] = {0};
    char dst_ip[INET6_ADDRSTRLEN] = {0};
    int family = flow->version == 6 ? AF_INET6 : AF_INET;
    if (inet_ntop(family, flow->src, src_ip, sizeof(src_ip)) == NULL) {
        snprintf(src_ip, sizeof(src_ip), "0.0.0.0");
    }
    if (inet_ntop(family, flow->dst, dst_ip, sizeof(dst_ip)) == NULL) {
        snprintf(dst_ip, sizeof(dst_ip), "0.0.0.0");
    }
    char process_ts[64] = {0};
    xbits_format_utc_ns(process_ts, sizeof(process_ts));

    ndpi_risk risk = flow->ndpi_flow->risk;
    struct xbits_buf buf = {0};
    bool ok = XBITS_APPEND_LIT(&buf, "{\"instance_id\":") &&
        xbits_buf_append_json_string(&buf, exporter->config.instance_id) &&
        xbits_buf_appendf(&buf, ",\"epoch\":%llu,\"flow_id\":%u,\"src_ip\":",
                          (unsigned long long)exporter->epoch_ms,
                          (unsigned int)flow->flow_id) &&
        xbits_buf_append_json_string(&buf, src_ip) &&
        XBITS_APPEND_LIT(&buf, ",\"dest_ip\":") &&
        xbits_buf_append_json_string(&buf, dst_ip) &&
        xbits_buf_appendf(&buf,
            ",\"src_port\":%u,\"dst_port\":%u,\"proto\":\"%s\","
            "\"first_seen\":%.3f,\"last_seen\":%.3f,\"time_precision\":\"ms\","
            "\"process_ts_utc_ns\":",
            (unsigned int)flow->src_port, (unsigned int)flow->dst_port,
            xbits_proto_string(flow->l4_proto),
            (double)flow->first_seen_ms / 1000.0,
            (double)flow->last_seen_ms / 1000.0) &&
        xbits_buf_append_json_string(&buf, process_ts) &&
        xbits_buf_appendf(&buf,
            ",\"ndpi\":{\"application\":") &&
        xbits_buf_append_json_string(&buf, application) &&
        xbits_buf_appendf(&buf,
            ",\"application_id\":%u,\"master_protocol\":", (unsigned int)proto_id) &&
        xbits_buf_append_json_string(&buf, master_protocol) &&
        XBITS_APPEND_LIT(&buf, ",\"protocol_by_port\":") &&
        xbits_buf_append_json_string(&buf, protocol_by_port) &&
        XBITS_APPEND_LIT(&buf, ",\"category\":") &&
        xbits_buf_append_json_string(&buf, category) &&
        XBITS_APPEND_LIT(&buf, ",\"breed\":") &&
        xbits_buf_append_json_string(&buf, breed) &&
        xbits_buf_appendf(&buf,
            ",\"confidence\":\"%s\",\"confidence_code\":%u,\"encrypted\":%s,"
            "\"risk\":{\"bitmap\":\"0x%llx\",\"bitmap_version\":",
            confidence, (unsigned int)confidence_code,
            encrypted ? "true" : "false",
            (unsigned long long)risk) &&
        xbits_buf_append_json_string(&buf, exporter->config.risk_bitmap_version) &&
        XBITS_APPEND_LIT(&buf, ",\"model_version\":") &&
        xbits_buf_append_json_string(&buf, exporter->config.model_version) &&
        XBITS_APPEND_LIT(&buf, ",\"bits\":[");
    if (!ok) {
        free(buf.data);
        return NULL;
    }
    bool first_bit = true;
    for (int bit = 1; bit < (int)NDPI_MAX_RISK && bit < 64; bit++) {
        if ((risk & (1ULL << bit)) == 0) {
            continue;
        }
        const char *shortname = ndpi_risk_shortnames[bit];
        if (shortname == NULL || shortname[0] == '\0') {
            shortname = "unknown";
        }
        if (!xbits_buf_appendf(&buf, "%s", first_bit ? "" : ",") ||
            !xbits_buf_append_json_string(&buf, shortname)) {
            ok = false;
            break;
        }
        first_bit = false;
    }
    if (ok && !XBITS_APPEND_LIT(&buf, "],\"bit_ids\":[")) {
        ok = false;
    }
    if (ok) {
        first_bit = true;
        for (int bit = 1; bit < (int)NDPI_MAX_RISK && bit < 64; bit++) {
            if ((risk & (1ULL << bit)) == 0) {
                continue;
            }
            const char *shortname = ndpi_risk_shortnames[bit];
            if (shortname == NULL || shortname[0] == '\0') {
                shortname = "unknown";
            }
            char bit_id[160];
            snprintf(bit_id, sizeof(bit_id), "%s:%d", shortname, bit);
            if (!xbits_buf_appendf(&buf, "%s", first_bit ? "" : ",") ||
                !xbits_buf_append_json_string(&buf, bit_id)) {
                ok = false;
                break;
            }
            first_bit = false;
        }
    }
    if (ok && !XBITS_APPEND_LIT(&buf, "],\"details\":{")) {
        ok = false;
    }
    if (ok) {
        first_bit = true;
        for (int bit = 1; bit < (int)NDPI_MAX_RISK && bit < 64; bit++) {
            if ((risk & (1ULL << bit)) == 0) {
                continue;
            }
            const char *shortname = ndpi_risk_shortnames[bit];
            if (shortname == NULL || shortname[0] == '\0') {
                shortname = "unknown";
            }
            ndpi_risk_info *info = ndpi_risk2severity((ndpi_risk_enum)bit);
            uint16_t score_client = 0, score_server = 0;
            uint16_t score_total = ndpi_risk2score(1ULL << bit, &score_client, &score_server);
            if (!first_bit && !XBITS_APPEND_LIT(&buf, ",")) {
                ok = false;
                break;
            }
            if (!xbits_buf_append_json_string(&buf, shortname) ||
                !XBITS_APPEND_LIT(&buf, ":{\"severity\":") ||
                !xbits_buf_append_json_string(&buf, info ? xbits_severity_upper(info->severity) : "UNKNOWN") ||
                !xbits_buf_appendf(&buf,
                    ",\"score_total\":%u,\"score_client\":%u,\"score_server\":%u}",
                    (unsigned int)score_total, (unsigned int)score_client, (unsigned int)score_server)) {
                ok = false;
                break;
            }
            first_bit = false;
        }
    }
    if (ok && !XBITS_APPEND_LIT(&buf, "}}")) {
        ok = false;
    }
    if (ok && !classification_unknown && !xbits_append_tls_quic_json(exporter, &buf, flow, final)) {
        ok = false;
    }
    if (ok) {
        double duration_ms = flow->last_seen_ms >= flow->first_seen_ms
            ? (double)(flow->last_seen_ms - flow->first_seen_ms) : 0.0;
        double iat_avg = flow->iat_count ? (double)flow->iat_sum_ms / (double)flow->iat_count : 0.0;
        double pktlen_avg = flow->pktlen_count
            ? (double)flow->pktlen_sum / (double)flow->pktlen_count : 0.0;
        ok = xbits_buf_appendf(&buf,
            ",\"flow\":{\"duration_ms\":%.3f,\"src_packets\":%llu,\"dst_packets\":%llu,"
            "\"src_bytes\":%llu,\"dst_bytes\":%llu,"
            "\"iat_min_ms\":%llu,\"iat_avg_ms\":%.3f,\"iat_max_ms\":%llu,"
            "\"pktlen_min\":%llu,\"pktlen_avg\":%.3f,\"pktlen_max\":%llu,"
            "\"bidirectional\":%s}",
            duration_ms,
            (unsigned long long)flow->src_packets, (unsigned long long)flow->dst_packets,
            (unsigned long long)flow->src_bytes, (unsigned long long)flow->dst_bytes,
            (unsigned long long)flow->iat_min_ms, iat_avg, (unsigned long long)flow->iat_max_ms,
            (unsigned long long)flow->pktlen_min, pktlen_avg, (unsigned long long)flow->pktlen_max,
            (flow->src_packets > 0 && flow->dst_packets > 0) ? "true" : "false") &&
            XBITS_APPEND_LIT(&buf, "},\"provenance\":{\"ndpi_version\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.ndpi_version) &&
            XBITS_APPEND_LIT(&buf, ",\"binary_sha256\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.ndpi_binary_sha256) &&
            XBITS_APPEND_LIT(&buf, ",\"config_sha256\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.ndpi_config_sha256) &&
            XBITS_APPEND_LIT(&buf, ",\"exporter_version\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.exporter_version) &&
            XBITS_APPEND_LIT(&buf, ",\"exporter_binary_sha256\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.exporter_binary_sha256) &&
            XBITS_APPEND_LIT(&buf, ",\"exporter_config_sha256\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.exporter_config_sha256) &&
            XBITS_APPEND_LIT(&buf, ",\"license_mode\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.license_mode) &&
            XBITS_APPEND_LIT(&buf, ",\"license_sha256\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.license_sha256) &&
            XBITS_APPEND_LIT(&buf, ",\"risk_bitmap_version\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.risk_bitmap_version) &&
            XBITS_APPEND_LIT(&buf, ",\"model_version\":") &&
            xbits_buf_append_json_string(&buf, exporter->config.model_version) &&
            XBITS_APPEND_LIT(&buf, "}}");
    }
    if (!ok) {
        free(buf.data);
        return NULL;
    }
    *out_length = buf.len;
    return buf.data;
}

static void xbits_emit_flow_hint(struct xbits_exporter *exporter, struct xbits_flow *flow) {
    size_t payload_length = 0;
    char *payload = xbits_serialize_flow_hint(exporter, flow, &payload_length);
    if (payload == NULL) {
        xbits_record_drop(exporter, XBITS_DROP_OVERSIZE);
        return;
    }
    xbits_offer_payload(exporter, payload, payload_length);
    free(payload);
}

static void xbits_free_flow(struct xbits_exporter *exporter, struct xbits_flow *flow) {
    if (flow->ndpi_flow != NULL) {
        ndpi_free_flow(flow->ndpi_flow);
        flow->ndpi_flow = NULL;
    }
    (void)exporter;
    free(flow);
}

static void xbits_remove_flow(struct xbits_exporter *exporter, struct xbits_flow *flow, bool emit) {
    uint64_t hash = xbits_hash_key(&flow->key);
    size_t bucket = (size_t)(hash % XBITS_FLOW_BUCKETS);
    struct xbits_flow **link = &exporter->buckets[bucket];
    while (*link != NULL && *link != flow) {
        link = &(*link)->next;
    }
    if (*link == flow) {
        *link = flow->next;
    }
    if (emit && !flow->emitted) {
        xbits_emit_flow_hint(exporter, flow);
        flow->emitted = 1;
    }
    xbits_free_flow(exporter, flow);
}

static void xbits_emit_and_clear_flows(struct xbits_exporter *exporter) {
    for (size_t bucket = 0; bucket < XBITS_FLOW_BUCKETS; bucket++) {
        while (exporter->buckets[bucket] != NULL) {
            xbits_remove_flow(exporter, exporter->buckets[bucket], true);
        }
    }
    xbits_flush_nonblocking(exporter);
}

static struct xbits_flow *xbits_lookup_or_create_flow(
        struct xbits_exporter *exporter,
        const struct xbits_flow_key *key,
        uint8_t version,
        const uint8_t *src, const uint8_t *dst,
        uint16_t src_port, uint16_t dst_port,
        uint8_t l4_proto,
        uint64_t time_ms) {
    uint64_t hash = xbits_hash_key(key);
    size_t bucket = (size_t)(hash % XBITS_FLOW_BUCKETS);
    for (struct xbits_flow *flow = exporter->buckets[bucket]; flow != NULL; flow = flow->next) {
        if (memcmp(&flow->key, key, sizeof(*key)) == 0) {
            flow->last_seen_ms = time_ms;
            return flow;
        }
    }
    struct xbits_flow *flow = calloc(1, sizeof(*flow));
    if (flow == NULL) {
        return NULL;
    }
    size_t addr_len = version == 6 ? 16 : 4;
    flow->key = *key;
    flow->flow_id = exporter->next_flow_id++;
    flow->version = version;
    memcpy(flow->src, src, addr_len);
    memcpy(flow->dst, dst, addr_len);
    flow->src_port = src_port;
    flow->dst_port = dst_port;
    flow->l4_proto = l4_proto;
    flow->first_seen_ms = time_ms;
    flow->last_seen_ms = time_ms;
    uint32_t flow_size = ndpi_detection_get_sizeof_ndpi_flow_struct();
    flow->ndpi_flow = (struct ndpi_flow_struct *)ndpi_flow_malloc(flow_size);
    if (flow->ndpi_flow == NULL) {
        free(flow);
        return NULL;
    }
    memset(flow->ndpi_flow, 0, flow_size);
    flow->next = exporter->buckets[bucket];
    exporter->buckets[bucket] = flow;
    exporter->counters.flows_seen++;
    return flow;
}

static int xbits_compare_endpoints(const uint8_t *ip_a, uint16_t port_a,
                                   const uint8_t *ip_b, uint16_t port_b,
                                   size_t addr_len) {
    int cmp = memcmp(ip_a, ip_b, addr_len);
    if (cmp != 0) {
        return cmp;
    }
    if (port_a < port_b) {
        return -1;
    }
    if (port_a > port_b) {
        return 1;
    }
    return 0;
}

static bool xbits_parse_transport(const uint8_t *ip, size_t ip_len, uint8_t l4_proto,
                                  size_t l3_header_len, uint16_t *sport, uint16_t *dport,
                                  uint16_t *icmp_type, uint16_t *icmp_code,
                                  bool *tcp_fin, bool *tcp_rst, bool *tcp_syn,
                                  bool *tcp_has_payload) {
    *sport = 0;
    *dport = 0;
    *icmp_type = 0;
    *icmp_code = 0;
    *tcp_fin = false;
    *tcp_rst = false;
    *tcp_syn = false;
    *tcp_has_payload = false;
    if (ip_len < l3_header_len) {
        return false;
    }
    const uint8_t *l4 = ip + l3_header_len;
    size_t l4_len = ip_len - l3_header_len;
    if (l4_proto == IPPROTO_TCP) {
        if (l4_len < 14) {
            return false;
        }
        memcpy(sport, l4, 2);
        memcpy(dport, l4 + 2, 2);
        *sport = ntohs(*sport);
        *dport = ntohs(*dport);
        uint8_t flags = l4[13];
        const size_t tcp_hdr_len = (size_t)((l4[12] >> 4) & 0x0f) * 4;
        if (tcp_hdr_len >= 20 && l4_len > tcp_hdr_len) {
            *tcp_has_payload = true;
        }
        *tcp_fin = (flags & 0x01) != 0;
        *tcp_rst = (flags & 0x04) != 0;
        *tcp_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
    } else if (l4_proto == IPPROTO_UDP) {
        if (l4_len < 4) {
            return false;
        }
        memcpy(sport, l4, 2);
        memcpy(dport, l4 + 2, 2);
        *sport = ntohs(*sport);
        *dport = ntohs(*dport);
    } else if (l4_proto == IPPROTO_ICMP || l4_proto == IPPROTO_ICMPV6) {
        if (l4_len >= 2) {
            *icmp_type = l4[0];
            *icmp_code = l4[1];
        }
    }
    return true;
}

static void xbits_record_packet_stats(struct xbits_flow *flow,
                                      const uint8_t *src, uint16_t sport,
                                      size_t addr_len, uint64_t packet_bytes,
                                      uint64_t time_ms);

static void xbits_handle_packet(struct xbits_exporter *exporter,
                                const struct pcap_pkthdr *header,
                                const uint8_t *packet) {
    if (header == NULL || packet == NULL || header->caplen < 4) {
        return;
    }
    uint16_t ethertype = 0;
    size_t offset = 0;
    bool is_ipv4 = false;
    bool is_ipv6 = false;

    switch (exporter->datalink) {
        case DLT_EN10MB:
            if (header->caplen < 14) return;
            ethertype = (uint16_t)((packet[12] << 8) | packet[13]);
            offset = 14;
            while ((ethertype == 0x8100 || ethertype == 0x88a8) && header->caplen >= offset + 4) {
                ethertype = (uint16_t)((packet[offset + 2] << 8) | packet[offset + 3]);
                offset += 4;
            }
            is_ipv4 = ethertype == 0x0800;
            is_ipv6 = ethertype == 0x86DD;
            break;
        case DLT_LINUX_SLL:
            if (header->caplen < 16) return;
            ethertype = (uint16_t)((packet[14] << 8) | packet[15]);
            offset = 16;
            is_ipv4 = ethertype == 0x0800;
            is_ipv6 = ethertype == 0x86DD;
            break;
        case DLT_LINUX_SLL2:
            if (header->caplen < 20) return;
            ethertype = (uint16_t)((packet[0] << 8) | packet[1]);
            offset = 20;
            is_ipv4 = ethertype == 0x0800;
            is_ipv6 = ethertype == 0x86DD;
            break;
        case DLT_RAW:
        case DLT_IPV4:
        case DLT_IPV6:
            if (header->caplen < 1) return;
            if (exporter->datalink == DLT_IPV4) {
                is_ipv4 = true;
            } else if (exporter->datalink == DLT_IPV6) {
                is_ipv6 = true;
            } else {
                uint8_t version = packet[0] >> 4;
                is_ipv4 = version == 4;
                is_ipv6 = version == 6;
            }
            break;
        case DLT_NULL:
            if (header->caplen < 4) return;
            offset = 4;
            uint32_t family = 0;
            memcpy(&family, packet, 4);
            is_ipv4 = family == 2 || family == 0x02000000;
            is_ipv6 = family == 10 || family == 0x0a000000;
            break;
        default:
            return;
    }
    if (!is_ipv4 && !is_ipv6) {
        return;
    }
    if (offset >= header->caplen) {
        return;
    }

    const uint8_t *ip = packet + offset;
    size_t caplen = header->caplen - offset;
    uint8_t version = 0;
    uint8_t l4_proto = 0;
    const uint8_t *src = NULL;
    const uint8_t *dst = NULL;
    size_t l3_header_len = 0;
    size_t ip_len = 0;

    if (is_ipv4) {
        if (caplen < 20 || (ip[0] >> 4) != 4) return;
        version = 4;
        size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
        if (ihl < 20 || caplen < ihl) return;
        uint16_t total_len = (uint16_t)((ip[2] << 8) | ip[3]);
        if (total_len < ihl) return;
        uint16_t frag = (uint16_t)((ip[6] << 8) | ip[7]);
        if ((frag & 0x1fff) != 0) return; /* skip non-first fragments */
        l4_proto = ip[9];
        src = ip + 12;
        dst = ip + 16;
        l3_header_len = ihl;
        ip_len = total_len <= caplen ? total_len : caplen;
    } else {
        if (caplen < 40 || (ip[0] >> 4) != 6) return;
        version = 6;
        uint16_t payload_len = (uint16_t)((ip[4] << 8) | ip[5]);
        l4_proto = ip[6];
        src = ip + 8;
        dst = ip + 24;
        l3_header_len = 40;
        ip_len = (size_t)payload_len + 40;
        if (ip_len > caplen) ip_len = caplen;
        /* Walk simple IPv6 extension headers (hop-by-hop/routing/dest). */
        size_t walk = 40;
        while ((l4_proto == 0 || l4_proto == 43 || l4_proto == 60) && ip_len >= walk + 8) {
            uint8_t next = ip[walk];
            size_t ext_len = ((size_t)ip[walk + 1] + 1) * 8;
            if (ext_len < 8 || walk + ext_len > ip_len) return;
            walk += ext_len;
            l4_proto = next;
        }
        if (l4_proto == 44) return; /* skip IPv6 fragments */
        l3_header_len = walk;
    }
    if (ip_len < 20) {
        return;
    }

    uint16_t sport = 0, dport = 0, icmp_type = 0, icmp_code = 0;
    bool tcp_fin = false;
    bool tcp_rst = false;
    bool tcp_syn = false;
    bool tcp_has_payload = false;
    if (!xbits_parse_transport(ip, ip_len, l4_proto, l3_header_len,
                               &sport, &dport, &icmp_type, &icmp_code,
                               &tcp_fin, &tcp_rst, &tcp_syn, &tcp_has_payload)) {
        return;
    }

    size_t addr_len = version == 6 ? 16 : 4;
    struct xbits_flow_key key;
    memset(&key, 0, sizeof(key));
    key.version = version;
    key.proto = l4_proto;
    if (xbits_compare_endpoints(src, sport, dst, dport, addr_len) <= 0) {
        memcpy(key.a, src, addr_len);
        key.a_port = sport;
        memcpy(key.b, dst, addr_len);
        key.b_port = dport;
    } else {
        memcpy(key.a, dst, addr_len);
        key.a_port = dport;
        memcpy(key.b, src, addr_len);
        key.b_port = sport;
    }

    uint64_t time_ms = (uint64_t)header->ts.tv_sec * 1000ULL +
                       (uint64_t)header->ts.tv_usec / 1000ULL;
    /* TCP connection-instance reuse: a fresh SYN without ACK for an existing
     * 5-tuple starts a new connection instance; emit and replace the old flow
     * so a reused tuple gets a distinct flow_id. Pure SYN retransmits before
     * any other packet stay on the same instance. */
    if (l4_proto == IPPROTO_TCP && tcp_syn) {
        uint64_t hash = xbits_hash_key(&key);
        size_t bucket = (size_t)(hash % XBITS_FLOW_BUCKETS);
        struct xbits_flow *existing = NULL;
        for (struct xbits_flow *f = exporter->buckets[bucket]; f != NULL; f = f->next) {
            if (memcmp(&f->key, &key, sizeof(key)) == 0) {
                existing = f;
                break;
            }
        }
        if (existing != NULL &&
            (existing->closed || existing->emitted || existing->saw_syn == 0 ||
             (existing->src_packets + existing->dst_packets) > 1)) {
            if (!existing->emitted) {
                xbits_emit_flow_hint(exporter, existing);
                existing->emitted = 1;
            }
            xbits_remove_flow(exporter, existing, false);
        }
    }
    struct xbits_flow *flow = xbits_lookup_or_create_flow(
        exporter, &key, version, src, dst, sport, dport, l4_proto, time_ms);
    if (flow == NULL) {
        return;
    }
    if (l4_proto == IPPROTO_TCP && tcp_syn) {
        flow->saw_syn = 1;
    }
    flow->last_seen_ms = time_ms;
    xbits_record_packet_stats(flow, src, sport, addr_len, (uint64_t)ip_len, time_ms);
    const bool from_initiator = memcmp(src, flow->src, addr_len) == 0 && sport == flow->src_port;
    if (l4_proto == IPPROTO_TCP && tcp_has_payload) {
        const bool first_payload_this_dir = from_initiator ? !flow->src_payload_seen
                                                            : !flow->dst_payload_seen;
        if (from_initiator) {
            flow->src_payload_seen = 1;
        } else {
            flow->dst_payload_seen = 1;
        }
        /* If the first direction's payload did not classify the flow, nDPI has
         * excluded dissectors; when the opposite direction's first payload
         * arrives (e.g. server HTTP response after a client FIN/unknown data),
         * allow dissectors to re-evaluate instead of freezing Unknown. */
        if (first_payload_this_dir && flow->src_payload_seen && flow->dst_payload_seen &&
            flow->ndpi_flow->detected_protocol_stack[0] == NDPI_PROTOCOL_UNKNOWN) {
            memset(&flow->ndpi_flow->excluded_dissectors_bitmask, 0,
                   sizeof(flow->ndpi_flow->excluded_dissectors_bitmask));
        }
    }
    flow->detected = ndpi_detection_process_packet(
        exporter->ndpi_str, flow->ndpi_flow, ip, (unsigned short)ip_len, time_ms, NULL);
    if (l4_proto == IPPROTO_TCP && !flow->closed) {
        /* Complete only on bidirectional FIN or terminal RST. A single
         * direction FIN is a half-close: keep processing packets (e.g. a
         * server HTTP response after the client FIN) and only finalize at
         * actual completion, idle timeout or end-of-capture flush. */
        if (xbits_tcp_lifecycle_note(&flow->tcp_lifecycle, from_initiator ? 1 : 0,
                                     tcp_fin ? 1 : 0, tcp_rst ? 1 : 0)) {
            flow->closed = 1;
            flow->closed_at_ms = time_ms;
            if (!flow->emitted) {
                xbits_emit_flow_hint(exporter, flow);
                flow->emitted = 1;
            }
            xbits_flush_nonblocking(exporter);
        }
    }
}

static void xbits_expire_idle_flows(struct xbits_exporter *exporter, uint64_t now_ms) {
    for (size_t bucket = 0; bucket < XBITS_FLOW_BUCKETS; bucket++) {
        struct xbits_flow *flow = exporter->buckets[bucket];
        while (flow != NULL) {
            struct xbits_flow *next = flow->next;
            if (flow->closed && flow->emitted &&
                now_ms > flow->closed_at_ms && now_ms - flow->closed_at_ms >= 30000ULL) {
                xbits_remove_flow(exporter, flow, false);
            } else if (exporter->config.flow_idle_ms != 0 &&
                       now_ms > flow->last_seen_ms &&
                       now_ms - flow->last_seen_ms >= exporter->config.flow_idle_ms) {
                xbits_remove_flow(exporter, flow, true);
            }
            flow = next;
        }
    }
    xbits_flush_nonblocking(exporter);
}

/* ------------------------------------------------------------------------- */
/* CLI / lifecycle                                                           */
/* ------------------------------------------------------------------------- */

static bool xbits_env_required(const char *name, char *dst, size_t dst_size) {
    const char *value = getenv(name);
    if (value == NULL || value[0] == '\0' || strlen(value) >= dst_size) {
        fprintf(stderr, "xbits-ndpi-exporter: required provenance env %s is missing or too long\n", name);
        return false;
    }
    snprintf(dst, dst_size, "%s", value);
    return true;
}

static bool xbits_env_normalized_sha256(const char *name, char *dst, size_t dst_size) {
    const char *value = getenv(name);
    if (value == NULL || value[0] == '\0' || dst_size < 65) {
        fprintf(stderr, "xbits-ndpi-exporter: required provenance env %s is missing or too long\n", name);
        return false;
    }
    if (!xbits_sha256_normalize(value, dst)) {
        fprintf(stderr, "xbits-ndpi-exporter: required provenance env %s must be a SHA-256 digest\n", name);
        return false;
    }
    return true;
}

static bool xbits_load_provenance_config(struct xbits_config *cfg) {
    const char *version = getenv("XBITS_NDPI_VERSION");
    if (version != NULL && version[0] != '\0') {
        if (strlen(version) >= sizeof(cfg->ndpi_version)) return false;
        snprintf(cfg->ndpi_version, sizeof(cfg->ndpi_version), "%s", version);
    } else {
        char *revision = ndpi_revision();
        if (revision == NULL || revision[0] == '\0') {
            fprintf(stderr, "xbits-ndpi-exporter: ndpi_revision() returned no version\n");
            return false;
        }
        snprintf(cfg->ndpi_version, sizeof(cfg->ndpi_version), "%s", revision);
    }
    const char *exporter_version = getenv("XBITS_NDPI_EXPORTER_VERSION");
    if (exporter_version == NULL || exporter_version[0] == '\0') {
        exporter_version = XBITS_EXPORTER_VERSION;
    }
    if (strlen(exporter_version) >= sizeof(cfg->exporter_version)) return false;
    snprintf(cfg->exporter_version, sizeof(cfg->exporter_version), "%s", exporter_version);
    return xbits_env_required("XBITS_NDPI_BINARY_SHA256", cfg->ndpi_binary_sha256, sizeof(cfg->ndpi_binary_sha256)) &&
           xbits_env_normalized_sha256("XBITS_NDPI_CONFIG_SHA256", cfg->ndpi_config_sha256, sizeof(cfg->ndpi_config_sha256)) &&
           xbits_env_required("XBITS_EXPORTER_BINARY_SHA256", cfg->exporter_binary_sha256, sizeof(cfg->exporter_binary_sha256)) &&
           xbits_env_normalized_sha256("XBITS_EXPORTER_CONFIG_SHA256", cfg->exporter_config_sha256, sizeof(cfg->exporter_config_sha256)) &&
           xbits_env_required("XBITS_LICENSE_MODE", cfg->license_mode, sizeof(cfg->license_mode)) &&
           xbits_env_required("XBITS_LICENSE_SHA256", cfg->license_sha256, sizeof(cfg->license_sha256)) &&
           xbits_env_required("XBITS_RISK_BITMAP_VERSION", cfg->risk_bitmap_version, sizeof(cfg->risk_bitmap_version)) &&
           xbits_env_required("XBITS_MODEL_VERSION", cfg->model_version, sizeof(cfg->model_version));
}

static void xbits_record_packet_stats(struct xbits_flow *flow,
                                      const uint8_t *src, uint16_t sport,
                                      size_t addr_len, uint64_t packet_bytes,
                                      uint64_t time_ms) {
    bool from_initiator = memcmp(src, flow->src, addr_len) == 0 && sport == flow->src_port;
    if (from_initiator) {
        flow->src_packets++;
        flow->src_bytes += packet_bytes;
    } else {
        flow->dst_packets++;
        flow->dst_bytes += packet_bytes;
    }
    if (flow->pktlen_count == 0 || packet_bytes < flow->pktlen_min) flow->pktlen_min = packet_bytes;
    if (flow->pktlen_count == 0 || packet_bytes > flow->pktlen_max) flow->pktlen_max = packet_bytes;
    flow->pktlen_sum += packet_bytes;
    flow->pktlen_count++;
    if (flow->has_last_packet_ms && time_ms >= flow->last_packet_ms) {
        uint64_t iat = time_ms - flow->last_packet_ms;
        if (flow->iat_count == 0 || iat < flow->iat_min_ms) flow->iat_min_ms = iat;
        if (flow->iat_count == 0 || iat > flow->iat_max_ms) flow->iat_max_ms = iat;
        flow->iat_sum_ms += iat;
        flow->iat_count++;
    }
    flow->last_packet_ms = time_ms;
    flow->has_last_packet_ms = 1;
}

static void xbits_usage(const char *program) {
    fprintf(stderr,
            "usage: %s [--version] [--instance-id <id>] [--probe-id <id>] "
            "[--iface <iface>] [--capture-point-id <id>] "
            "[--socket-dir /run/xbits/sockets] [--status-socket-path <path>] [--gateway-uid <uid>] "
            "[--normalization-config <path>] [--normalization-receipt <path>] "
            "[--queue-max-bytes <n>] [--queue-max-items <n>] "
            "[--flow-idle-ms <ms>] [--pcap <file> | -i <iface>] [--hold-seconds <n>]\n",
            program);
}

static bool xbits_set_string(char *dst, size_t dst_size, const char *value) {
    if (value == NULL || strlen(value) >= dst_size) {
        return false;
    }
    snprintf(dst, dst_size, "%s", value);
    return true;
}

static bool xbits_configure_ndpi_normalization(
        struct ndpi_detection_module_struct *ndpi,
        const struct xbits_norm_config *config,
        char *err,
        size_t err_size) {
    char blocks[16];
    int blocks_len = snprintf(blocks, sizeof(blocks), "%u", config->tls_max_blocks);
    if (blocks_len < 0 || (size_t)blocks_len >= sizeof(blocks)) {
        snprintf(err, err_size, "tls_max_blocks cannot be formatted");
        return false;
    }
    const struct {
        const char *param;
        const char *value;
        const char *expected;
    } settings[3] = {
        {
            "metadata.ja3s_fingerprint",
            config->ja3s_fingerprint_enabled ? "enable" : "disable",
            config->ja3s_fingerprint_enabled ? "1" : "0",
        },
        {
            "metadata.ja4c_fingerprint",
            config->ja4c_fingerprint_enabled ? "enable" : "disable",
            config->ja4c_fingerprint_enabled ? "1" : "0",
        },
        {
            "max_num_blocks_to_analyze",
            blocks,
            blocks,
        },
    };
    for (size_t i = 0; i < sizeof(settings) / sizeof(settings[0]); i++) {
        ndpi_cfg_error rc = ndpi_set_config(ndpi, "tls", settings[i].param, settings[i].value);
        if (rc != NDPI_CFG_OK) {
            snprintf(err, err_size, "ndpi_set_config(tls.%s) returned %d", settings[i].param, (int)rc);
            return false;
        }
        char actual[128];
        memset(actual, 0, sizeof(actual));
        char *readback = ndpi_get_config(ndpi, "tls", settings[i].param, actual, (int)sizeof(actual) - 1);
        if (readback == NULL || strcmp(actual, settings[i].expected) != 0) {
            snprintf(err, err_size, "ndpi_get_config(tls.%s) did not match the requested value", settings[i].param);
            return false;
        }
    }
    return true;
}

static bool xbits_remove_normalization_receipt(const struct xbits_config *cfg) {
    char err[256];
    if (!xbits_norm_remove_receipt(cfg->normalization_receipt_path, err, sizeof(err))) {
        fprintf(stderr, "xbits-ndpi-exporter: cannot remove normalization receipt: %s\n", err);
        return false;
    }
    return true;
}

int main(int argc, char **argv) {
    struct xbits_exporter exporter;
    memset(&exporter, 0, sizeof(exporter));
    exporter.data_fd = -1;
    exporter.status_fd = -1;
    exporter.datalink = DLT_EN10MB;

    struct xbits_config *cfg = &exporter.config;
    xbits_set_string(cfg->probe_id, sizeof(cfg->probe_id), "probe-review-01");
    xbits_set_string(cfg->iface, sizeof(cfg->iface), "eth0");
    xbits_set_string(cfg->instance_id, sizeof(cfg->instance_id), "01");
    xbits_set_string(cfg->capture_point_id, sizeof(cfg->capture_point_id), "cp-review-01");
    xbits_set_string(cfg->socket_dir, sizeof(cfg->socket_dir), "/run/xbits/sockets");
    xbits_set_string(cfg->normalization_config_path, sizeof(cfg->normalization_config_path),
                     "/run/xbits/config/ndpi-normalization.conf");
    xbits_set_string(cfg->normalization_receipt_path, sizeof(cfg->normalization_receipt_path),
                     "/run/xbits/status/ndpi-normalization.receipt.json");
    cfg->queue_max_bytes = XBITS_DEFAULT_QUEUE_BYTES;
    cfg->queue_max_items = XBITS_DEFAULT_QUEUE_ITEMS;
    cfg->flow_idle_ms = XBITS_DEFAULT_FLOW_IDLE_MS;
    cfg->hold_seconds = 0.0;
    cfg->gateway_uid = -1;
    bool metadata_iface_set = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--version") == 0) {
            printf("xbits-ndpi-exporter %s (nDPI %s)\n",
                   XBITS_EXPORTER_VERSION, XBITS_NDPI_VERSION);
            return 0;
        } else if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            xbits_usage(argv[0]);
            return 0;
        } else if (strcmp(arg, "--instance-id") == 0 && i + 1 < argc) {
            if (!xbits_set_string(cfg->instance_id, sizeof(cfg->instance_id), argv[++i])) return 2;
        } else if (strcmp(arg, "--probe-id") == 0 && i + 1 < argc) {
            if (!xbits_set_string(cfg->probe_id, sizeof(cfg->probe_id), argv[++i])) return 2;
        } else if (strcmp(arg, "--iface") == 0 && i + 1 < argc) {
            if (!xbits_set_string(cfg->iface, sizeof(cfg->iface), argv[++i])) return 2;
            metadata_iface_set = true;
            if (cfg->capture_iface[0] == '\0') {
                xbits_set_string(cfg->capture_iface, sizeof(cfg->capture_iface), cfg->iface);
            }
        } else if (strcmp(arg, "-i") == 0 && i + 1 < argc) {
            if (!xbits_set_string(cfg->capture_iface, sizeof(cfg->capture_iface), argv[++i])) return 2;
            if (!metadata_iface_set) {
                xbits_set_string(cfg->iface, sizeof(cfg->iface), cfg->capture_iface);
            }
        } else if (strcmp(arg, "--capture-point-id") == 0 && i + 1 < argc) {
            if (!xbits_set_string(cfg->capture_point_id, sizeof(cfg->capture_point_id), argv[++i])) return 2;
        } else if (strcmp(arg, "--socket-dir") == 0 && i + 1 < argc) {
            if (!xbits_set_string(cfg->socket_dir, sizeof(cfg->socket_dir), argv[++i])) return 2;
        } else if (strcmp(arg, "--status-socket-path") == 0 && i + 1 < argc) {
            if (!xbits_set_string(cfg->status_socket_path, sizeof(cfg->status_socket_path), argv[++i])) return 2;
        } else if (strcmp(arg, "--normalization-config") == 0 && i + 1 < argc) {
            if (!xbits_set_string(cfg->normalization_config_path, sizeof(cfg->normalization_config_path), argv[++i])) return 2;
        } else if (strcmp(arg, "--normalization-receipt") == 0 && i + 1 < argc) {
            if (!xbits_set_string(cfg->normalization_receipt_path, sizeof(cfg->normalization_receipt_path), argv[++i])) return 2;
        } else if (strcmp(arg, "--gateway-uid") == 0 && i + 1 < argc) {
            char *endptr = NULL;
            unsigned long long value = strtoull(argv[++i], &endptr, 10);
            if (endptr == argv[i] || *endptr != '\0' || value > 4294967295ULL) return 2;
            cfg->gateway_uid = (int64_t)value;
        } else if (strcmp(arg, "--socket-group") == 0 && i + 1 < argc) {
            if (strcmp(argv[++i], "xbits-io-ndpi") != 0) {
                fprintf(stderr, "xbits-ndpi-exporter: socket group is fixed to xbits-io-ndpi\n");
                return 2;
            }
        } else if (strcmp(arg, "--queue-max-bytes") == 0 && i + 1 < argc) {
            cfg->queue_max_bytes = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(arg, "--queue-max-items") == 0 && i + 1 < argc) {
            cfg->queue_max_items = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(arg, "--flow-idle-ms") == 0 && i + 1 < argc) {
            cfg->flow_idle_ms = strtoull(argv[++i], NULL, 10);
        } else if ((strcmp(arg, "--pcap") == 0 || strcmp(arg, "-r") == 0) && i + 1 < argc) {
            if (!xbits_set_string(cfg->pcap_path, sizeof(cfg->pcap_path), argv[++i])) return 2;
            cfg->have_pcap = true;
        } else if (strcmp(arg, "--hold-seconds") == 0 && i + 1 < argc) {
            cfg->hold_seconds = strtod(argv[++i], NULL);
        } else {
            xbits_usage(argv[0]);
            return 2;
        }
    }

    char id_err[256];
    if (!xbits_validate_instance_id(cfg->instance_id, id_err, sizeof(id_err))) {
        fprintf(stderr, "xbits-ndpi-exporter: %s\n", id_err);
        return 2;
    }
    if (strcmp(cfg->socket_dir, "/run/xbits/sockets") != 0) {
        fprintf(stderr, "xbits-ndpi-exporter: socket_dir must be exactly /run/xbits/sockets\n");
        return 2;
    }
    {
        char path_err[256];
        if (!xbits_norm_validate_path(cfg->normalization_config_path, path_err, sizeof(path_err))) {
            fprintf(stderr, "xbits-ndpi-exporter: invalid normalization config path: %s\n", path_err);
            return 2;
        }
        if (!xbits_norm_validate_path(cfg->normalization_receipt_path, path_err, sizeof(path_err))) {
            fprintf(stderr, "xbits-ndpi-exporter: invalid normalization receipt path: %s\n", path_err);
            return 2;
        }
    }
    char expected_status[XBITS_MAX_PATH];
    snprintf(expected_status, sizeof(expected_status),
             "/run/xbits/status/ndpi-%s.sock", cfg->instance_id);
    if (cfg->status_socket_path[0] == '\0') {
        snprintf(cfg->status_socket_path, sizeof(cfg->status_socket_path),
                 "%s", expected_status);
    } else if (strcmp(cfg->status_socket_path, expected_status) != 0) {
        fprintf(stderr, "xbits-ndpi-exporter: status_socket_path must be exactly %s\n",
                expected_status);
        return 2;
    }
    snprintf(cfg->data_socket_path, sizeof(cfg->data_socket_path),
             "/run/xbits/sockets/ndpi-%s-hint.sock", cfg->instance_id);
    if (cfg->gateway_uid < 0) {
        cfg->gateway_uid = (int64_t)geteuid();
    }
    exporter.gateway_uid = (uint64_t)cfg->gateway_uid;
    {
        struct group *data_group = getgrnam("xbits-io-ndpi");
        struct group *status_group = getgrnam("xbits");
        if (data_group == NULL || status_group == NULL) {
            fprintf(stderr, "xbits-ndpi-exporter: required socket groups xbits-io-ndpi/xbits are missing\n");
            return 1;
        }
        exporter.data_gid = data_group->gr_gid;
        exporter.status_gid = status_group->gr_gid;
    }
    {
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        exporter.epoch_ms = (uint64_t)now.tv_sec * 1000ULL + (uint64_t)now.tv_nsec / 1000000ULL;
        if (exporter.epoch_ms == 0) {
            exporter.epoch_ms = 1;
        }
    }
    {
        char norm_err[256];
        if (!xbits_norm_remove_receipt(cfg->normalization_receipt_path, norm_err, sizeof(norm_err))) {
            fprintf(stderr, "xbits-ndpi-exporter: cannot remove stale normalization receipt: %s\n", norm_err);
            return 1;
        }
    }
    if (!xbits_load_provenance_config(cfg)) {
        return 1;
    }

    struct xbits_norm_config normalization;
    {
        char norm_err[256];
        if (!xbits_norm_load(cfg->normalization_config_path, &normalization, norm_err, sizeof(norm_err))) {
            fprintf(stderr, "xbits-ndpi-exporter: invalid normalization config: %s\n", norm_err);
            return 1;
        }
    }

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = xbits_signal_handler;
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);

    exporter.ndpi_str = ndpi_init_detection_module(NULL, NDPI_LICENSE_NOT_FOR_PROFIT_LGPL);
    if (exporter.ndpi_str == NULL) {
        fprintf(stderr, "xbits-ndpi-exporter: ndpi_init_detection_module failed\n");
        return 1;
    }
    {
        char norm_err[256];
        if (!xbits_configure_ndpi_normalization(exporter.ndpi_str, &normalization, norm_err, sizeof(norm_err))) {
            fprintf(stderr, "xbits-ndpi-exporter: cannot apply normalization config: %s\n", norm_err);
            ndpi_exit_detection_module(exporter.ndpi_str);
            return 1;
        }
    }
    if (ndpi_finalize_initialization(exporter.ndpi_str) != 0) {
        fprintf(stderr, "xbits-ndpi-exporter: ndpi_finalize_initialization failed\n");
        ndpi_exit_detection_module(exporter.ndpi_str);
        return 1;
    }
    if (normalization.present) {
        snprintf(cfg->ndpi_config_sha256, sizeof(cfg->ndpi_config_sha256), "%s", normalization.config_sha256);
    }
    exporter.status_fd = xbits_open_status_socket(&exporter);
    if (exporter.status_fd < 0) {
        fprintf(stderr, "xbits-ndpi-exporter: cannot open status socket %s: %s\n",
                cfg->status_socket_path, strerror(errno));
        ndpi_exit_detection_module(exporter.ndpi_str);
        return 1;
    }
    char errbuf[PCAP_ERRBUF_SIZE];
    memset(errbuf, 0, sizeof(errbuf));
    pcap_t *pcap = NULL;
    if (cfg->have_pcap) {
        pcap = pcap_open_offline(cfg->pcap_path, errbuf);
        if (pcap == NULL) {
            fprintf(stderr, "xbits-ndpi-exporter: pcap_open_offline(%s): %s\n",
                    cfg->pcap_path, errbuf);
            close(exporter.status_fd);
            exporter.status_fd = -1;
            unlink(cfg->status_socket_path);
            (void)xbits_remove_normalization_receipt(cfg);
            ndpi_exit_detection_module(exporter.ndpi_str);
            return 1;
        }
    } else {
        const char *device = cfg->capture_iface[0] ? cfg->capture_iface : cfg->iface;
        pcap = pcap_open_live(device, 65535, 1, 100, errbuf);
        if (pcap == NULL) {
            fprintf(stderr, "xbits-ndpi-exporter: pcap_open_live(%s): %s\n", device, errbuf);
            close(exporter.status_fd);
            exporter.status_fd = -1;
            unlink(cfg->status_socket_path);
            (void)xbits_remove_normalization_receipt(cfg);
            ndpi_exit_detection_module(exporter.ndpi_str);
            return 1;
        }
    }
    exporter.datalink = pcap_datalink(pcap);

    /* Publish the receipt only once capture is actually open. The gateway
     * treats it as proof that this process consumed the snapshot, so a failed
     * pcap open or early startup error must never leave a brief confirmable
     * receipt behind. */
    if (normalization.present) {
        char norm_err[256];
        if (!xbits_norm_write_receipt(
                cfg->normalization_receipt_path,
                &normalization,
                cfg->exporter_config_sha256,
                norm_err,
                sizeof(norm_err))) {
            fprintf(stderr, "xbits-ndpi-exporter: cannot write normalization receipt: %s\n", norm_err);
            pcap_close(pcap);
            close(exporter.status_fd);
            exporter.status_fd = -1;
            unlink(cfg->status_socket_path);
            (void)xbits_remove_normalization_receipt(cfg);
            ndpi_exit_detection_module(exporter.ndpi_str);
            return 1;
        }
    }

    if (cfg->have_pcap) {
        uint64_t packet_count = 0;
        for (;;) {
            struct pcap_pkthdr *header = NULL;
            const u_char *packet = NULL;
            int rc = pcap_next_ex(pcap, &header, &packet);
            if (rc == 1) {
                xbits_handle_packet(&exporter, header, packet);
                packet_count++;
                if ((packet_count & 0x0f) == 0) {
                    xbits_serve_status(&exporter);
                    xbits_flush_nonblocking(&exporter);
                }
                if (g_stop_requested) {
                    break;
                }
            } else if (rc == 0) {
                xbits_serve_status(&exporter);
                xbits_flush_nonblocking(&exporter);
            } else {
                break;
            }
        }
    } else {
        uint64_t last_scan_ms = 0;
        /* Publish the live handle for the signal handler; cleared before the
         * close below so a late SIGTERM never calls pcap_breakloop on a freed
         * pcap_t. */
        g_signal_pcap = pcap;
        while (!g_stop_requested) {
            struct pcap_pkthdr *header = NULL;
            const u_char *packet = NULL;
            int rc = pcap_next_ex(pcap, &header, &packet);
            if (rc == 1) {
                xbits_handle_packet(&exporter, header, packet);
                uint64_t now_ms = (uint64_t)header->ts.tv_sec * 1000ULL +
                                  (uint64_t)header->ts.tv_usec / 1000ULL;
                if (now_ms > last_scan_ms + 1000ULL) {
                    xbits_expire_idle_flows(&exporter, now_ms);
                    last_scan_ms = now_ms;
                }
            } else if (rc == PCAP_ERROR_BREAK) {
                /* Only pcap_breakloop() from the SIGTERM/SIGINT handler returns
                 * PCAP_ERROR_BREAK; a read timeout returns 0. Leave through the
                 * normal cleanup either way. */
                break;
            } else if (rc < 0) {
                fprintf(stderr, "xbits-ndpi-exporter: pcap_next_ex: %s\n",
                        pcap_geterr(pcap));
                break;
            }
            xbits_serve_status(&exporter);
            xbits_flush_nonblocking(&exporter);
            if (g_stop_requested) {
                break;
            }
        }
        g_signal_pcap = NULL;
    }
    pcap_close(pcap);
    xbits_emit_and_clear_flows(&exporter);

    if (cfg->hold_seconds > 0.0 && !g_stop_requested) {
        struct timespec start, now;
        clock_gettime(CLOCK_MONOTONIC, &start);
        for (;;) {
            xbits_serve_status(&exporter);
            xbits_flush_nonblocking(&exporter);
            struct timespec pause = {.tv_sec = 0, .tv_nsec = 20 * 1000 * 1000};
            nanosleep(&pause, NULL);
            clock_gettime(CLOCK_MONOTONIC, &now);
            double elapsed = (double)(now.tv_sec - start.tv_sec) +
                             (double)(now.tv_nsec - start.tv_nsec) / 1e9;
            if (elapsed >= cfg->hold_seconds || g_stop_requested) {
                break;
            }
        }
    }

    /* Graceful stop: drain queued frames while the gateway may still read,
     * bounded to 2 seconds; then account any remaining frames as disconnected. */
    for (int attempt = 0; attempt < 200 && exporter.queue_head != NULL; attempt++) {
        xbits_flush_nonblocking(&exporter);
        if (exporter.queue_head == NULL) {
            break;
        }
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        nanosleep(&pause, NULL);
    }
    xbits_flush_nonblocking(&exporter);
    xbits_queue_drop_all(&exporter, XBITS_DROP_DISCONNECTED);
    xbits_close_data_socket(&exporter);
    if (exporter.status_fd >= 0) {
        close(exporter.status_fd);
        exporter.status_fd = -1;
        unlink(cfg->status_socket_path);
    }
    bool clean = xbits_remove_normalization_receipt(cfg);
    xbits_emit_and_clear_flows(&exporter);
    xbits_queue_drop_all(&exporter, XBITS_DROP_DISCONNECTED);
    ndpi_exit_detection_module(exporter.ndpi_str);
    return clean ? 0 : 1;
}
