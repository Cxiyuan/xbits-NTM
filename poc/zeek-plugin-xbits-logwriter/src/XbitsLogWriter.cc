// Draft xbits-logwriter backend implementation. NOT required to compile yet.
// Boundary reminders:
//   - sends exact raw record bytes with outer xbits.ingress.meta.v1 header +
//     length_prefix_u32be payload framing;
//   - never constructs xbits.event.v1, never assigns epoch/seq/event_id, never
//     writes tmpfs checkpoints;
//   - bounded in-process FIFO, non-blocking AF_UNIX socket, tail-drop and count
//     on queue_full/disconnected/write_error/oversize;
//   - no local log file, no filesystem FIFO, never blocks capture/script thread.
#include "XbitsLogWriter.h"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace xbits::logging::writer {

using xbits::logwriter::PluginConfig;

XbitsLogWriter::~XbitsLogWriter() {
    CloseDataSocket();
    CloseStatusSocket();
}

bool XbitsLogWriter::DoInit(const WriterInfo& info, int num_fields,
                            const zeek::threading::Field* const* fields) {
    (void)info;
    (void)num_fields;
    (void)fields;
    std::string error;
    if (!xbits::logwriter::LoadConfig("/etc/xbits/zeek-plugin.conf", config_, error)) {
        // TODO(r3): report via zeek reporter/Error() once build chain is wired.
        return false;
    }
    // TODO(r3): derive stream_name_ via config_.stream_map using the writer
    // name/filter metadata, never by parsing payload bytes.
    stream_name_ = SelectStream();
    queue_.clear();
    queue_bytes_ = 0;
    counters_ = SourceCounters{};
    if (!ConnectDataSocket()) {
        RecordDrop("disconnected");
        // Keep running: reconnect on heartbeat/flush; never block and never
        // fall back to a local file.
    }
    // TODO(r3): open read-only status socket /run/xbits/status/<instance_id>.sock
    // (mode 0660, gateway UID only) with xbits.source_status.v1 JSON responses.
    OpenStatusSocket();
    return true;
}

std::string XbitsLogWriter::SelectStream() const {
    // TODO(r3): lookup the actual writer/filter name in config_.stream_map
    // (e.g. weird -> weird, xbits_http_raw -> raw, * -> meta).
    auto it = config_.stream_map.find("*");
    if (it != config_.stream_map.end()) {
        return it->second;
    }
    return "meta";
}

bool XbitsLogWriter::ConnectDataSocket() {
    CloseDataSocket();
    const std::string path = config_.socket_dir + "/zeek-" + config_.instance_id + "-" + stream_name_ + ".sock";
    data_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (data_fd_ < 0) {
        return false;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) {
        CloseDataSocket();
        return false;
    }
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
    if (::connect(data_fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            CloseDataSocket();
            return false;
        }
    }
    return true;
}

void XbitsLogWriter::CloseDataSocket() {
    if (data_fd_ >= 0) {
        ::close(data_fd_);
        data_fd_ = -1;
    }
}

void XbitsLogWriter::RecordDrop(const std::string& reason) {
    counters_.dropped_total++;
    counters_.dropped_by_reason[reason]++;
}

bool XbitsLogWriter::EnqueueRecord(std::vector<uint8_t> record) {
    counters_.offered_total++;
    const int64_t max_bytes = config_.queue_max_bytes > 0 ? config_.queue_max_bytes : 16777216;
    const int64_t max_items = config_.queue_max_items > 0 ? config_.queue_max_items : 8192;
    const int64_t size = static_cast<int64_t>(record.size());
    // Oversized raw record: tail-drop without truncation.
    if (size > max_bytes) {
        RecordDrop("oversize");
        return false;
    }
    if (static_cast<int64_t>(queue_.size()) + 1 > max_items ||
        static_cast<int64_t>(queue_bytes_ + static_cast<uint64_t>(size)) > max_bytes) {
        // Tail-drop incoming frame; never block capture/script thread.
        RecordDrop("queue_full");
        return false;
    }
    queue_bytes_ += static_cast<uint64_t>(size);
    queue_.push_back(std::move(record));
    counters_.queue_depth = queue_.size();
    counters_.queue_bytes = queue_bytes_;
    return true;
}

bool XbitsLogWriter::DoWrite(int num_fields,
                             const zeek::threading::Field* const* fields,
                             zeek::threading::Value** vals) {
    // TODO(r3): serialize exact raw record bytes for Zeek 9.0.2 JSON output
    // using the pinned formatter; do not add envelope fields or rewrite the
    // engine timestamp. The draft only wires counters and bounded queueing.
    desc_.Clear();
    // TODO(r3): formatter->Describe(&desc_, num_fields, fields, vals);
    (void)num_fields;
    (void)fields;
    (void)vals;
    const std::string raw = desc_.Description();
    if (data_fd_ < 0 && !ConnectDataSocket()) {
        RecordDrop("disconnected");
        return true; // never fail Zeek capture/script thread
    }
    std::vector<uint8_t> record(raw.begin(), raw.end());
    if (!EnqueueRecord(std::move(record))) {
        return true;
    }
    FlushNonBlocking();
    return true;
}

void XbitsLogWriter::FlushNonBlocking() {
    if (data_fd_ < 0) {
        if (!ConnectDataSocket()) {
            RecordDrop("disconnected");
            return;
        }
    }
    while (!queue_.empty()) {
        const auto& record = queue_.front();
        source_seq_++;
        // TODO(r3): prefix each frame with
        //   u32be meta_len | xbits.ingress.meta.v1 meta JSON | u32be payload_len | raw record
        // where capture_ts/timestamp_source/capture_ts_meta/event_ts come from
        // the capture path and source{engine,stream,instance_id,capture_point_id}
        // match the protected binding. The draft writes only length_prefix_u32be
        // as a placeholder shape.
        const uint32_t length = htonl(static_cast<uint32_t>(record.size()));
        uint8_t header[4];
        std::memcpy(header, &length, sizeof(header));
        struct iovec iov[2];
        iov[0].iov_base = header;
        iov[0].iov_len = sizeof(header);
        iov[1].iov_base = const_cast<uint8_t*>(record.data());
        iov[1].iov_len = record.size();
        struct msghdr message{};
        message.msg_iov = iov;
        message.msg_iovlen = 2;
        ssize_t sent = ::sendmsg(data_fd_, &message, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                // Socket backpressure: keep the bounded queue and retry later;
                // never block and never write partial frames as complete records.
                return;
            }
            RecordDrop("write_error");
            CloseDataSocket();
            return;
        }
        if (static_cast<size_t>(sent) != sizeof(header) + record.size()) {
            // Partial frame is counted and the connection is dropped; a partial
            // frame is never emitted as a complete record.
            RecordDrop("write_error");
            CloseDataSocket();
            return;
        }
        queue_bytes_ -= static_cast<uint64_t>(record.size());
        queue_.pop_front();
        counters_.sent_total++;
        counters_.queue_depth = queue_.size();
        counters_.queue_bytes = queue_bytes_;
    }
}

bool XbitsLogWriter::DoRotate(const char* rotated_path, double open,
                              double close, bool terminating) {
    (void)rotated_path;
    (void)open;
    (void)close;
    (void)terminating;
    // No local log files exist; rotation is a no-op. Declared interface shape
    // requires FinishedRotation() in a real Zeek backend.
    // TODO(r3): FinishedRotation();
    return true;
}

bool XbitsLogWriter::DoFlush(double network_time) {
    (void)network_time;
    FlushNonBlocking();
    return true;
}

bool XbitsLogWriter::DoFinish(double network_time) {
    (void)network_time;
    FlushNonBlocking();
    CloseDataSocket();
    CloseStatusSocket();
    return true;
}

bool XbitsLogWriter::DoHeartbeat(double network_time, double current_time) {
    (void)network_time;
    (void)current_time;
    FlushNonBlocking();
    return true;
}

bool XbitsLogWriter::OpenStatusSocket() {
    // TODO(r3): implement read-only local Unix status socket at
    // config_.status_socket_path, mode 0660, gateway UID only, responding with
    // xbits.source_status.v1 JSON (offered_total/sent_total/dropped_total/
    // dropped_by_reason/queue_depth/queue_bytes; no payload).
    return false;
}

void XbitsLogWriter::CloseStatusSocket() {
    if (status_fd_ >= 0) {
        ::close(status_fd_);
        status_fd_ = -1;
    }
}

std::string XbitsLogWriter::SourceStatusJSON() const {
    std::ostringstream out;
    out << "{\"schema\":\"xbits.source_status.v1\",\"source\":\"zeek\","
        << "\"instance_id\":\"" << config_.instance_id << "\","
        << "\"probe_id\":\"" << config_.probe_id << "\","
        << "\"iface\":\"" << config_.iface << "\","
        << "\"streams\":{\"" << stream_name_ << "\":{"
        << "\"offered_total\":" << counters_.offered_total << ","
        << "\"sent_total\":" << counters_.sent_total << ","
        << "\"dropped_total\":" << counters_.dropped_total << ","
        << "\"dropped_by_reason\":{";
    bool first = true;
    for (const auto& [reason, count] : counters_.dropped_by_reason) {
        if (!first) {
            out << ",";
        }
        first = false;
        out << "\"" << reason << "\":" << count;
    }
    out << "},\"queue_depth\":" << counters_.queue_depth
        << ",\"queue_bytes\":" << counters_.queue_bytes << "}}}";
    return out.str();
}

std::string XbitsLogWriter::BuildIngressMetaJSON(uint64_t source_seq) const {
    // TODO(r3): fill capture_ts/timestamp_source/capture_ts_meta/event_ts from
    // the Zeek capture path (shared packet header timestamp, never wall-clock
    // processing time) and source fields from config_.
    std::ostringstream out;
    out << "{\"v\":\"xbits.ingress.meta.v1\",\"capture_ts\":\"\","
        << "\"timestamp_source\":\"SW\",\"capture_ts_meta\":{"
        << "\"origin\":\"tp_status_ts_software\",\"timezone\":\"UTC\","
        << "\"precision\":\"ns\",\"source_precision\":\"us\","
        << "\"normalization\":\"floor_to_ns\"},\"event_ts\":null,"
        << "\"source\":{\"engine\":\"zeek\",\"stream\":\"" << stream_name_
        << "\",\"instance_id\":\"" << config_.instance_id
        << "\",\"capture_point_id\":\"" << config_.capture_point_id
        << "\"},\"source_seq\":" << source_seq << "}";
    return out.str();
}

} // namespace xbits::logging::writer
