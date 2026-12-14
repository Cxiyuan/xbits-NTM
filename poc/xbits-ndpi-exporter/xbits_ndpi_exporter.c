/*
 * xbits-ndpi-exporter draft skeleton (C, links libndpi).
 *
 * Boundary:
 *   - first-party exporter linking libndpi; per-flow callback writes hints to
 *     a non-blocking AF_UNIX socket using length_prefix_u32be framing plus the
 *     local xbits.ingress.meta.v1 capture metadata header;
 *   - no file paths for logs, no ndpiReader -k/-K JSON files, no filesystem
 *     FIFO, no local disk fallback;
 *   - bounded in-process queue (4 MiB / 2048 items default); tail-drop with
 *     counters on disconnected/queue_full/write_error/oversize;
 *   - capture_ts must come from the captured packet timestamp
 *     (pcap_pkthdr.ts / capture loop TPACKET header), never processing wall
 *     clock; nDPI flow first/last_seen ms stays in payload and declares
 *     source_precision=ms;
 *   - hint/observation only (with confidence), never finding/alert and never
 *     overriding Zeek/Suricata authority.
 *
 * TODO(r3): wire the pinned libndpi 6.0 detection/flow callback and JSON hint
 * serializer; this draft keeps the callback/queue/counter/socket skeleton.
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <ndpi_api.h>
#include <ndpi_main.h>
#include <ndpi_typedefs.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define XBITS_MAX_PAYLOAD_BYTES 8388608
#define XBITS_MAX_FRAME_BYTES 33554432
#define XBITS_DEFAULT_QUEUE_BYTES 4194304
#define XBITS_DEFAULT_QUEUE_ITEMS 2048

#define XBITS_MAX_PATH 256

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

struct xbits_counters {
    uint64_t flows_seen;
    uint64_t offered_total;
    uint64_t sent_total;
    uint64_t dropped_total;
    uint64_t dropped_by_reason[XBITS_DROP_REASON_COUNT];
    uint64_t queue_depth;
    uint64_t queue_bytes;
};

struct xbits_queue_item {
    uint8_t *frame;
    size_t length;
    struct xbits_queue_item *next;
};

struct xbits_config {
    char probe_id[128];
    char iface[64];
    char instance_id[128];
    char capture_point_id[128];
    char data_socket_path[XBITS_MAX_PATH];
    char status_socket_path[XBITS_MAX_PATH];
    uint64_t queue_max_bytes;
    uint64_t queue_max_items;
};

/*
 * Draft flow-hint projection passed from the libndpi per-flow callback.
 * TODO(r3): replace with fields extracted from the pinned libndpi 6.0 flow
 * struct/treatment callback and keep only hint/observation + confidence.
 */
struct xbits_flow_hint {
    uint32_t flow_id;
    uint8_t l3_type; /* 4 or 6 */
    uint32_t src_ip_v4;
    uint32_t dst_ip_v4;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t l4_protocol;
    uint32_t ndpi_protocol;
    uint32_t ndpi_category;
    uint64_t first_seen_ms;
    uint64_t last_seen_ms;
    uint8_t confidence_code;
};

struct xbits_exporter {
    struct xbits_config config;
    int data_fd;
    int status_fd;
    uint64_t source_seq;
    struct xbits_queue_item *queue_head;
    struct xbits_queue_item *queue_tail;
    struct xbits_counters counters;
};

static volatile sig_atomic_t g_stop_requested = 0;

static void xbits_signal_handler(int signum) {
    (void)signum;
    g_stop_requested = 1;
}

static void xbits_init_config(struct xbits_config *config, const char *probe_id,
                              const char *iface, const char *instance_id,
                              const char *capture_point_id) {
    memset(config, 0, sizeof(*config));
    snprintf(config->probe_id, sizeof(config->probe_id), "%s", probe_id);
    snprintf(config->iface, sizeof(config->iface), "%s", iface);
    snprintf(config->instance_id, sizeof(config->instance_id), "%s", instance_id);
    snprintf(config->capture_point_id, sizeof(config->capture_point_id), "%s", capture_point_id);
    snprintf(config->data_socket_path, sizeof(config->data_socket_path),
             "/run/xbits/sockets/ndpi-%s-hint.sock", instance_id);
    snprintf(config->status_socket_path, sizeof(config->status_socket_path),
             "/run/xbits/status/%s.sock", instance_id);
    config->queue_max_bytes = XBITS_DEFAULT_QUEUE_BYTES;
    config->queue_max_items = XBITS_DEFAULT_QUEUE_ITEMS;
}

static void xbits_record_drop(struct xbits_exporter *exporter, enum xbits_drop_reason reason) {
    exporter->counters.dropped_total++;
    exporter->counters.dropped_by_reason[reason]++;
}

static int xbits_open_unix_socket(const char *path, int socket_type) {
    int fd = socket(AF_UNIX, socket_type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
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
    strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

static void xbits_close_data_socket(struct xbits_exporter *exporter) {
    if (exporter->data_fd >= 0) {
        close(exporter->data_fd);
        exporter->data_fd = -1;
    }
}

/* Bounded in-process queue: tail-drop incoming frame on queue_full. */
static bool xbits_queue_push(struct xbits_exporter *exporter, uint8_t *frame, size_t length) {
    if ((uint64_t)length > exporter->config.queue_max_bytes ||
        exporter->counters.queue_depth + 1 > exporter->config.queue_max_items ||
        exporter->counters.queue_bytes + (uint64_t)length > exporter->config.queue_max_bytes) {
        xbits_record_drop(exporter, XBITS_DROP_QUEUE_FULL);
        free(frame);
        return false;
    }
    struct xbits_queue_item *item = calloc(1, sizeof(*item));
    if (item == NULL) {
        xbits_record_drop(exporter, XBITS_DROP_QUEUE_FULL);
        free(frame);
        return false;
    }
    item->frame = frame;
    item->length = length;
    if (exporter->queue_tail == NULL) {
        exporter->queue_head = item;
        exporter->queue_tail = item;
    } else {
        exporter->queue_tail->next = item;
        exporter->queue_tail = item;
    }
    exporter->counters.queue_depth++;
    exporter->counters.queue_bytes += (uint64_t)length;
    return true;
}

static void xbits_queue_pop(struct xbits_exporter *exporter) {
    struct xbits_queue_item *item = exporter->queue_head;
    if (item == NULL) {
        return;
    }
    exporter->queue_head = item->next;
    if (exporter->queue_head == NULL) {
        exporter->queue_tail = NULL;
    }
    exporter->counters.queue_depth--;
    exporter->counters.queue_bytes -= (uint64_t)item->length;
    free(item->frame);
    free(item);
}

/*
 * Draft JSON serialization for one flow hint. TODO(r3): match the frozen
 * ndpi.json.v6 schema exactly, including confidence/confidence_code, ndpi
 * version provenance and risk bitmap fields; include only hint/observation.
 */
static char *xbits_serialize_flow_hint(const struct xbits_exporter *exporter,
                                       const struct xbits_flow_hint *flow,
                                       size_t *out_length) {
    char buffer[2048];
    const char *proto = "OTHER";
    switch (flow->l4_protocol) {
    case IPPROTO_TCP:
        proto = "TCP";
        break;
    case IPPROTO_UDP:
        proto = "UDP";
        break;
    case IPPROTO_ICMP:
        proto = "ICMP";
        break;
    default:
        proto = "OTHER";
        break;
    }
    struct in_addr src4 = {.s_addr = htonl(flow->src_ip_v4)};
    struct in_addr dst4 = {.s_addr = htonl(flow->dst_ip_v4)};
    char src_ip[INET_ADDRSTRLEN] = {0};
    char dst_ip[INET_ADDRSTRLEN] = {0};
    if (flow->l3_type == 4) {
        inet_ntop(AF_INET, &src4, src_ip, sizeof(src_ip));
        inet_ntop(AF_INET, &dst4, dst_ip, sizeof(dst_ip));
    } else {
        /* TODO(r3): format IPv6 flow tuple canonically. */
        snprintf(src_ip, sizeof(src_ip), "::");
        snprintf(dst_ip, sizeof(dst_ip), "::");
    }
    /* TODO(r3): resolve application/category names and confidence/risk bitmap
     * from the pinned libndpi 6.0 API and emit the frozen ndpi.json.v6 shape. */
    const char *application = "Unknown";
    const char *category = "Unknown";
    int length = snprintf(
        buffer, sizeof(buffer),
        "{\"flow_id\":%u,\"src_ip\":\"%s\",\"dest_ip\":\"%s\","
        "\"src_port\":%u,\"dst_port\":%u,\"proto\":\"%s\","
        "\"ndpi\":{\"application\":\"%s\",\"category\":\"%s\","
        "\"confidence\":\"dpi\",\"confidence_code\":6,\"encrypted\":0},"
        "\"provenance\":{\"ndpi_version\":\"%s\"}}",
        flow->flow_id, src_ip, dst_ip, flow->src_port, flow->dst_port, proto,
        application, category, "6.0.0");
    (void)exporter;
    if (length <= 0 || (size_t)length >= sizeof(buffer)) {
        return NULL;
    }
    char *result = malloc((size_t)length + 1);
    if (result == NULL) {
        return NULL;
    }
    memcpy(result, buffer, (size_t)length + 1);
    *out_length = (size_t)length;
    return result;
}

/*
 * Draft outer frame: u32be meta_len | xbits.ingress.meta.v1 meta JSON |
 * u32be payload_len | exact raw payload bytes.
 * TODO(r3): fill capture_ts/timestamp_source/capture_ts_meta/event_ts from the
 * captured packet timestamp (pcap_pkthdr.ts / TPACKET header), never wall
 * clock; declare source_precision=ms when flow time is ms-truncated.
 */
static uint8_t *xbits_build_frame(struct xbits_exporter *exporter,
                                  const char *payload, size_t payload_length,
                                  size_t *out_length) {
    char meta[1024];
    exporter->source_seq++;
    int meta_length = snprintf(
        meta, sizeof(meta),
        "{\"v\":\"xbits.ingress.meta.v1\",\"capture_ts\":\"1970-01-01T00:00:00.000000000Z\","
        "\"timestamp_source\":\"SW\",\"capture_ts_meta\":{"
        "\"origin\":\"pcap_pkthdr\",\"timezone\":\"UTC\",\"precision\":\"ns\","
        "\"source_precision\":\"ms\",\"normalization\":\"floor_to_ns\"},"
        "\"event_ts\":null,\"source\":{\"engine\":\"ndpi\",\"stream\":\"hint\","
        "\"instance_id\":\"%s\",\"capture_point_id\":\"%s\"},\"source_seq\":%llu}",
        exporter->config.instance_id, exporter->config.capture_point_id,
        (unsigned long long)exporter->source_seq);
    if (meta_length <= 0 || (size_t)meta_length >= sizeof(meta) ||
        payload_length > XBITS_MAX_PAYLOAD_BYTES) {
        xbits_record_drop(exporter, XBITS_DROP_OVERSIZE);
        return NULL;
    }
    size_t frame_length = 4 + (size_t)meta_length + 4 + payload_length;
    if (frame_length > XBITS_MAX_FRAME_BYTES) {
        xbits_record_drop(exporter, XBITS_DROP_OVERSIZE);
        return NULL;
    }
    uint8_t *frame = malloc(frame_length);
    if (frame == NULL) {
        xbits_record_drop(exporter, XBITS_DROP_QUEUE_FULL);
        return NULL;
    }
    uint32_t be_meta_length = htonl((uint32_t)meta_length);
    uint32_t be_payload_length = htonl((uint32_t)payload_length);
    size_t offset = 0;
    memcpy(frame + offset, &be_meta_length, 4);
    offset += 4;
    memcpy(frame + offset, meta, (size_t)meta_length);
    offset += (size_t)meta_length;
    memcpy(frame + offset, &be_payload_length, 4);
    offset += 4;
    memcpy(frame + offset, payload, payload_length);
    *out_length = frame_length;
    return frame;
}

static void xbits_flush_nonblocking(struct xbits_exporter *exporter) {
    if (exporter->data_fd < 0) {
        exporter->data_fd = xbits_open_unix_socket(exporter->config.data_socket_path, SOCK_STREAM);
        if (exporter->data_fd < 0) {
            xbits_record_drop(exporter, XBITS_DROP_DISCONNECTED);
            return;
        }
    }
    while (exporter->queue_head != NULL) {
        struct xbits_queue_item *item = exporter->queue_head;
        ssize_t sent = send(exporter->data_fd, item->frame, item->length, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return; /* keep bounded queue; never block capture path */
            }
            xbits_record_drop(exporter, XBITS_DROP_WRITE_ERROR);
            xbits_close_data_socket(exporter);
            return;
        }
        if ((size_t)sent != item->length) {
            /* Partial frame: count and disconnect; never treat as complete. */
            xbits_record_drop(exporter, XBITS_DROP_WRITE_ERROR);
            xbits_close_data_socket(exporter);
            return;
        }
        exporter->counters.sent_total++;
        xbits_queue_pop(exporter);
    }
}

/*
 * Per-flow callback skeleton. TODO(r3): register this callback on the libndpi
 * 6.0 flow detection/treatment path; fill fields from the real flow struct and
 * use the captured packet timestamp for capture_ts.
 */
static void xbits_on_flow_callback(struct xbits_exporter *exporter,
                                   const struct xbits_flow_hint *flow,
                                   const struct timespec *packet_capture_ts) {
    (void)packet_capture_ts;
    exporter->counters.flows_seen++;
    exporter->counters.offered_total++;
    size_t payload_length = 0;
    char *payload = xbits_serialize_flow_hint(exporter, flow, &payload_length);
    if (payload == NULL) {
        xbits_record_drop(exporter, XBITS_DROP_OVERSIZE);
        return;
    }
    size_t frame_length = 0;
    uint8_t *frame = xbits_build_frame(exporter, payload, payload_length, &frame_length);
    free(payload);
    if (frame == NULL) {
        return;
    }
    if (xbits_queue_push(exporter, frame, frame_length)) {
        xbits_flush_nonblocking(exporter);
    }
}

/*
 * Read-only status socket skeleton (xbits.source_status.v1, mode 0660, gateway
 * UID only, no payload). TODO(r3): implement accept/read-only JSON response.
 */
static int xbits_open_status_socket(const struct xbits_config *config) {
    char directory[XBITS_MAX_PATH];
    snprintf(directory, sizeof(directory), "%s", config->status_socket_path);
    char *slash = strrchr(directory, '/');
    if (slash != NULL) {
        *slash = '\0';
        (void)mkdir(directory, 0755);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (strlen(config->status_socket_path) >= sizeof(address.sun_path)) {
        close(fd);
        return -1;
    }
    unlink(config->status_socket_path);
    strncpy(address.sun_path, config->status_socket_path, sizeof(address.sun_path) - 1);
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    (void)chmod(config->status_socket_path, 0660);
    if (listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void xbits_usage(const char *program) {
    fprintf(stderr,
            "usage: %s --instance-id <id> --probe-id <id> --iface <iface> "
            "--capture-point-id <id>\n",
            program);
}

int main(int argc, char **argv) {
    const char *probe_id = "probe-review-01";
    const char *iface = "eth0";
    const char *instance_id = "ndpi-01";
    const char *capture_point_id = "cp-review-01";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--instance-id") == 0 && i + 1 < argc) {
            instance_id = argv[++i];
        } else if (strcmp(argv[i], "--probe-id") == 0 && i + 1 < argc) {
            probe_id = argv[++i];
        } else if (strcmp(argv[i], "--iface") == 0 && i + 1 < argc) {
            iface = argv[++i];
        } else if (strcmp(argv[i], "--capture-point-id") == 0 && i + 1 < argc) {
            capture_point_id = argv[++i];
        } else {
            xbits_usage(argv[0]);
            return 2;
        }
    }

    struct xbits_exporter exporter;
    memset(&exporter, 0, sizeof(exporter));
    exporter.data_fd = -1;
    exporter.status_fd = -1;
    xbits_init_config(&exporter.config, probe_id, iface, instance_id, capture_point_id);

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = xbits_signal_handler;
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);

    /* TODO(r3): initialize libndpi 6.0 detection module, open the capture
     * source (AF_PACKET/TPACKET_V3 or pcap replay), and register the per-flow
     * callback. The draft only establishes socket/status/counter scaffolding;
     * it must never block capture or fall back to a file/FIFO. */
    exporter.status_fd = xbits_open_status_socket(&exporter.config);
    exporter.data_fd = xbits_open_unix_socket(exporter.config.data_socket_path, SOCK_STREAM);

    while (!g_stop_requested) {
        /* TODO(r3): blocking capture/detection loop (no busy-wait); call
         * xbits_on_flow_callback on flow completion/export and flush queue on
         * periodic timer/heartbeat. */
        xbits_flush_nonblocking(&exporter);
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        nanosleep(&pause, NULL);
    }

    xbits_flush_nonblocking(&exporter);
    xbits_close_data_socket(&exporter);
    if (exporter.status_fd >= 0) {
        close(exporter.status_fd);
        unlink(exporter.config.status_socket_path);
    }
    while (exporter.queue_head != NULL) {
        xbits_queue_pop(&exporter);
    }
    return 0;
}
