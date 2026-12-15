// xbits-logwriter backend: bounded in-process FIFO per stream, non-blocking
// AF_UNIX writes using length_prefix_u32be framing, tail-drop counters, and a
// read-only xbits.source_status.v1 Unix status socket. No envelopes, no
// epoch/seq/event_id, no checkpoint, no local log files, no FIFO transport.
#include "XbitsLogWriter.h"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <grp.h>
#include <map>
#include <memory>
#include <mutex>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

#include "zeek/threading/formatters/JSON.h"

namespace xbits::logging::writer {

namespace {

constexpr uint64_t kMaxPayloadBytes = 8388608;
constexpr uint64_t kMaxFrameBytes = 33554432;
constexpr const char* kConfigPath = "/etc/xbits/zeek-plugin.conf";

std::string JsonEscape(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 8);
    for (unsigned char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool EnsureParentDirectory(const std::string& path) {
    const auto slash = path.find_last_of('/');
    if (slash == std::string::npos || slash == 0) {
        return true;
    }
    const std::string dir = path.substr(0, slash);
    struct stat st {};
    if (stat(dir.c_str(), &st) == 0) {
        return S_ISDIR(st.st_mode);
    }
    std::string current;
    size_t pos = 0;
    while (pos <= dir.size()) {
        const size_t next = dir.find('/', pos);
        const std::string part = dir.substr(0, next == std::string::npos ? dir.size() : next);
        if (!part.empty() && mkdir(part.c_str(), 0755) != 0 && errno != EEXIST) {
            return false;
        }
        if (next == std::string::npos) {
            break;
        }
        pos = next + 1;
    }
    return stat(dir.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool PeerUidMatches(int fd, uid_t expected_uid, std::string* error = nullptr) {
    struct ucred cred {};
    socklen_t len = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        if (error) *error = "getsockopt(SO_PEERCRED) failed: " + std::string(std::strerror(errno));
        return false;
    }
    if (cred.uid != expected_uid) {
        if (error) {
            *error = "SO_PEERCRED UID mismatch: expected " + std::to_string(expected_uid) +
                     ", got " + std::to_string(cred.uid);
        }
        return false;
    }
    return true;
}

int ConnectUnixStream(const std::string& path, uid_t expected_uid) {
    struct stat st {};
    if (::lstat(path.c_str(), &st) != 0) {
        return -1;
    }
    if (!S_ISSOCK(st.st_mode) || (st.st_mode & 0777) != 0660) {
        return -1;
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) {
        ::close(fd);
        return -1;
    }
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(fd);
        return -1;
    }
    if (!PeerUidMatches(fd, expected_uid)) {
        ::close(fd);
        return -1;
    }
    return fd;
}

bool WriteAllNonBlocking(int fd, const std::string& data) {
    size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t sent = ::send(fd, data.data() + offset, data.size() - offset,
                                    MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                pollfd pfd {.fd = fd, .events = POLLOUT, .revents = 0};
                if (::poll(&pfd, 1, 100) > 0) {
                    continue;
                }
            }
            return false;
        }
        if (sent == 0) {
            return false;
        }
        offset += static_cast<size_t>(sent);
    }
    return true;
}

} // namespace

SourceCounters::SourceCounters() {
    dropped_by_reason["disconnected"] = 0;
    dropped_by_reason["queue_full"] = 0;
    dropped_by_reason["write_error"] = 0;
    dropped_by_reason["oversize"] = 0;
}

struct StreamState {
    struct QueuedFrame {
        std::vector<uint8_t> frame;
        size_t offset = 0;
    };

    std::mutex mutex;
    std::string name;
    std::string socket_path;
    int fd = -1;
    std::deque<QueuedFrame> queue;
    uint64_t queue_bytes = 0;
    SourceCounters counters;
    uint64_t max_items = 8192;
    uint64_t max_bytes = 16777216;
    uid_t expected_peer_uid = 0;

    void RecordDropLocked(const std::string& reason) {
        counters.dropped_total++;
        counters.dropped_by_reason[reason]++;
    }

    void CloseDataLocked() {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }

    bool EnsureConnectedLocked() {
        if (fd >= 0) {
            return true;
        }
        fd = ConnectUnixStream(socket_path, expected_peer_uid);
        return fd >= 0;
    }

    void PopFrontLocked() {
        if (queue.empty()) {
            return;
        }
        queue_bytes -= static_cast<uint64_t>(queue.front().frame.size());
        queue.pop_front();
        counters.queue_depth = queue.size();
        counters.queue_bytes = queue_bytes;
    }

    void DropAllLocked(const std::string& reason) {
        while (!queue.empty()) {
            RecordDropLocked(reason);
            PopFrontLocked();
        }
    }

    void FlushLocked() {
        if (queue.empty()) {
            return;
        }
        if (fd < 0 && !EnsureConnectedLocked()) {
            DropAllLocked("disconnected");
            return;
        }
        while (!queue.empty()) {
            QueuedFrame& item = queue.front();
            const ssize_t sent =
                ::send(fd, item.frame.data() + item.offset,
                       item.frame.size() - item.offset, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (sent < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return; // keep bounded queue, retry without blocking
                }
                DropAllLocked("write_error");
                CloseDataLocked();
                return;
            }
            if (sent == 0) {
                DropAllLocked("write_error");
                CloseDataLocked();
                return;
            }
            item.offset += static_cast<size_t>(sent);
            if (item.offset == item.frame.size()) {
                PopFrontLocked();
                counters.sent_total++;
            }
        }
    }

    void Offer(std::vector<uint8_t> record) {
        std::lock_guard<std::mutex> lock(mutex);
        counters.offered_total++;
        const uint64_t payload = static_cast<uint64_t>(record.size());
        const uint64_t frame = payload + 4;
        if (payload > kMaxPayloadBytes || frame > kMaxFrameBytes ||
            frame > max_bytes) {
            RecordDropLocked("oversize");
            return;
        }
        if (counters.queue_depth + 1 > max_items ||
            queue_bytes + frame > max_bytes) {
            RecordDropLocked("queue_full");
            return;
        }
        if (!EnsureConnectedLocked()) {
            RecordDropLocked("disconnected");
            return;
        }
        QueuedFrame item;
        item.frame.resize(static_cast<size_t>(frame));
        const uint32_t length = htonl(static_cast<uint32_t>(payload));
        std::memcpy(item.frame.data(), &length, sizeof(length));
        if (payload > 0) {
            std::memcpy(item.frame.data() + sizeof(length), record.data(),
                        static_cast<size_t>(payload));
        }
        queue_bytes += frame;
        queue.push_back(std::move(item));
        counters.queue_depth = queue.size();
        counters.queue_bytes = queue_bytes;
        FlushLocked();
    }

    void Flush() {
        std::lock_guard<std::mutex> lock(mutex);
        FlushLocked();
    }
};

namespace {

class Runtime {
public:
    static Runtime& Instance() {
        static Runtime runtime;
        return runtime;
    }

    bool EnsureInitialized(std::string& error) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (initialized_) {
            return true;
        }
        if (!xbits::logwriter::LoadConfig(kConfigPath, config_, error)) {
            return false;
        }
        if (config_.gateway_uid < 0) {
            config_.gateway_uid = static_cast<int64_t>(::geteuid());
        }
        if (::getgrnam("xbits-io-zeek") == nullptr) {
            error = "required socket group xbits-io-zeek is missing";
            return false;
        }
        const struct group* status_group = ::getgrnam("xbits");
        if (status_group == nullptr) {
            error = "required status socket group xbits is missing";
            return false;
        }
        status_gid_ = status_group->gr_gid;
        for (const auto& [key, target] : config_.stream_map) {
            (void)key;
            GetOrCreateStreamLocked(target, config_);
        }
        if (!StartStatusServerLocked(error)) {
            return false;
        }
        initialized_ = true;
        return true;
    }

    bool EmitRaw(const std::vector<uint8_t>& payload, std::string& error) {
        if (!EnsureInitialized(error)) {
            return false;
        }
        xbits::logwriter::PluginConfig cfg;
        if (!Config(cfg)) {
            error = "xbits-logwriter runtime not initialized";
            return false;
        }
        auto state = GetStream("raw", cfg);
        if (!state) {
            error = "xbits-logwriter raw stream unavailable";
            return false;
        }
        state->Offer(payload);
        return true;
    }

    bool Config(xbits::logwriter::PluginConfig& out) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!initialized_) {
            return false;
        }
        out = config_;
        return true;
    }

    std::shared_ptr<StreamState> GetStream(const std::string& name,
                                           const xbits::logwriter::PluginConfig& config) {
        std::lock_guard<std::mutex> lock(mutex_);
        return GetOrCreateStreamLocked(name, config);
    }

    void Shutdown() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!initialized_) {
                return;
            }
            stop_.store(true);
        }
        if (status_thread_.joinable()) {
            status_thread_.join();
        }
        std::lock_guard<std::mutex> lock(mutex_);
        if (status_fd_ >= 0) {
            ::close(status_fd_);
            status_fd_ = -1;
        }
        if (!config_.status_socket_path.empty()) {
            ::unlink(config_.status_socket_path.c_str());
        }
        for (auto& [name, state] : streams_) {
            std::lock_guard<std::mutex> slock(state->mutex);
            // Graceful stop: drain the bounded queue for up to two seconds
            // while the gateway may still be reading, then close.
            for (int i = 0; i < 200 && !state->queue.empty(); ++i) {
                state->FlushLocked();
                if (state->queue.empty()) {
                    break;
                }
                ::usleep(10000);
            }
            state->FlushLocked();
            state->CloseDataLocked();
        }
        streams_.clear();
        initialized_ = false;
        stop_.store(false);
    }

private:
    std::shared_ptr<StreamState> GetOrCreateStreamLocked(
            const std::string& name, const xbits::logwriter::PluginConfig& config) {
        auto it = streams_.find(name);
        if (it != streams_.end()) {
            return it->second;
        }
        auto state = std::make_shared<StreamState>();
        state->name = name;
        state->max_items = static_cast<uint64_t>(config.queue_max_items);
        state->max_bytes = static_cast<uint64_t>(config.queue_max_bytes);
        state->expected_peer_uid = static_cast<uid_t>(config.gateway_uid);
        state->socket_path = config.socket_dir + "/zeek-" + config.instance_id +
                             "-" + name + ".sock";
        streams_[name] = state;
        return state;
    }

    bool StartStatusServerLocked(std::string& error) {
        const std::string& path = config_.status_socket_path;
        if (path.size() >= sizeof(sockaddr_un::sun_path)) {
            error = "status_socket_path too long: " + path;
            return false;
        }
        if (!EnsureParentDirectory(path)) {
            error = "cannot create status socket directory for: " + path;
            return false;
        }
        ::unlink(path.c_str());
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            error = "cannot create status socket: " + std::string(std::strerror(errno));
            return false;
        }
        sockaddr_un address {};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            error = "cannot bind status socket " + path + ": " + std::string(std::strerror(errno));
            ::close(fd);
            return false;
        }
        if (::chown(path.c_str(), static_cast<uid_t>(-1), status_gid_) != 0) {
            error = "cannot chown status socket " + path + " to group xbits: " +
                    std::string(std::strerror(errno));
            ::close(fd);
            ::unlink(path.c_str());
            return false;
        }
        if (::chmod(path.c_str(), 0660) != 0) {
            error = "cannot chmod status socket " + path + ": " + std::string(std::strerror(errno));
            ::close(fd);
            ::unlink(path.c_str());
            return false;
        }
        if (::listen(fd, 16) != 0) {
            error = "cannot listen on status socket " + path + ": " + std::string(std::strerror(errno));
            ::close(fd);
            ::unlink(path.c_str());
            return false;
        }
        status_fd_ = fd;
        stop_.store(false);
        status_thread_ = std::thread([this]() { StatusLoop(); });
        return true;
    }

    std::string BuildStatusJSON() {
        xbits::logwriter::PluginConfig config_copy;
        std::vector<std::shared_ptr<StreamState>> states;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            config_copy = config_;
            for (const auto& [name, state] : streams_) {
                (void)name;
                states.push_back(state);
            }
        }
        std::ostringstream out;
        out << "{\"schema\":\"xbits.source_status.v1\",\"source\":\"zeek\","
            << "\"instance_id\":\"" << JsonEscape(config_copy.instance_id) << "\","
            << "\"probe_id\":\"" << JsonEscape(config_copy.probe_id) << "\","
            << "\"iface\":\"" << JsonEscape(config_copy.iface) << "\","
            << "\"streams\":{";
        bool first_stream = true;
        for (const auto& state : states) {
            std::lock_guard<std::mutex> lock(state->mutex);
            if (!first_stream) {
                out << ",";
            }
            first_stream = false;
            out << "\"" << JsonEscape(state->name) << "\":{"
                << "\"offered_total\":" << state->counters.offered_total << ","
                << "\"sent_total\":" << state->counters.sent_total << ","
                << "\"dropped_total\":" << state->counters.dropped_total << ","
                << "\"dropped_by_reason\":{";
            bool first_reason = true;
            for (const char* reason :
                 {"disconnected", "queue_full", "write_error", "oversize"}) {
                if (!first_reason) {
                    out << ",";
                }
                first_reason = false;
                auto it = state->counters.dropped_by_reason.find(reason);
                const uint64_t count =
                    it == state->counters.dropped_by_reason.end() ? 0 : it->second;
                out << "\"" << reason << "\":" << count;
            }
            out << "},\"queue_depth\":" << state->counters.queue_depth
                << ",\"queue_bytes\":" << state->counters.queue_bytes << "}";
        }
        out << "}}";
        return out.str();
    }

    void ServeStatusClient(int client_fd) {
        // Drain any optional JSON request without blocking. Leaving unread
        // bytes when closing an AF_UNIX stream causes ECONNRESET on the peer,
        // even after the response was written.
        char discard[256];
        while (true) {
            const ssize_t got = ::recv(client_fd, discard, sizeof(discard), MSG_DONTWAIT);
            if (got > 0) {
                continue;
            }
            if (got < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        const std::string body = BuildStatusJSON();
        WriteAllNonBlocking(client_fd, body);
        ::close(client_fd);
    }

    void FlushAllStreams() {
        std::vector<std::shared_ptr<StreamState>> states;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto& [name, state] : streams_) {
                (void)name;
                states.push_back(state);
            }
        }
        for (const auto& state : states) {
            state->Flush();
        }
    }

    void StatusLoop() {
        while (!stop_.load()) {
            pollfd pfd {.fd = status_fd_, .events = POLLIN, .revents = 0};
            const int ready = ::poll(&pfd, 1, 100);
            if (ready > 0 && (pfd.revents & POLLIN)) {
                while (true) {
                    const int client_fd =
                        ::accept4(status_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (client_fd < 0) {
                        if (errno == EINTR) {
                            continue;
                        }
                        break;
                    }
                    if (!PeerUidMatches(client_fd, static_cast<uid_t>(config_.gateway_uid))) {
                        ::close(client_fd);
                        continue;
                    }
                    ServeStatusClient(client_fd);
                }
            }
            FlushAllStreams();
        }
    }

    std::mutex mutex_;
    bool initialized_ = false;
    xbits::logwriter::PluginConfig config_;
    std::map<std::string, std::shared_ptr<StreamState>> streams_;
    int status_fd_ = -1;
    gid_t status_gid_ = 0;
    std::atomic<bool> stop_ {false};
    std::thread status_thread_;
};

} // namespace

XbitsLogWriter::XbitsLogWriter(zeek::logging::WriterFrontend* frontend)
    : zeek::logging::WriterBackend(frontend, /*send_heartbeats=*/true) {}

XbitsLogWriter::~XbitsLogWriter() {
    delete formatter_;
    formatter_ = nullptr;
}

bool XbitsLogWriter::DoInit(const WriterInfo& info, int num_fields,
                            const zeek::threading::Field* const* fields) {
    (void)num_fields;
    (void)fields;
    std::string error;
    auto& runtime = Runtime::Instance();
    if (!runtime.EnsureInitialized(error)) {
        Error(error.c_str());
        return false;
    }
    xbits::logwriter::PluginConfig cfg;
    if (!runtime.Config(cfg)) {
        Error("xbits-logwriter runtime not initialized");
        return false;
    }
    const std::string path = info.path ? info.path : "";
    bool matched = false;
    stream_name_ = xbits::logwriter::SelectStream(cfg, path, info.filter_name, &matched);
    if (stream_name_ != "meta" && stream_name_ != "weird" && stream_name_ != "raw") {
        const std::string msg = "xbits-logwriter invalid stream target: " + stream_name_;
        Error(msg.c_str());
        return false;
    }
    if (!matched) {
        Error("xbits-logwriter stream_map has no default binding");
        return false;
    }
    stream_ = runtime.GetStream(stream_name_, cfg);
    // site/xbits-http-structured.zeek serializes the nested structured record
    // with to_json() into one "json" string column; unwrap it so the meta
    // stream receives the exact nested JSON object (not a JSON string wrapper).
    structured_json_wrapper_ = path == "xbits_http_structured" || path == "xbits-http-structured";
    delete formatter_;
    formatter_ = new zeek::threading::formatter::JSON(
        this, zeek::threading::formatter::JSON::TS_EPOCH,
        /*include_unset_fields=*/false,
        zeek::threading::formatter::JSON::STRING_ESCAPE_POLICY_HEX);
    desc_.EnableUTF8();
    return true;
}

bool XbitsLogWriter::DoWrite(int num_fields,
                             const zeek::threading::Field* const* fields,
                             zeek::threading::Value** vals) {
    if (!stream_ || !formatter_) {
        return true;
    }
    if (structured_json_wrapper_ && num_fields == 1 && vals[0] != nullptr &&
        vals[0]->present && vals[0]->type == zeek::TYPE_STRING) {
        const char* data = vals[0]->val.string_val.data;
        const int length = vals[0]->val.string_val.length;
        if (data != nullptr && length >= 0) {
            std::vector<uint8_t> record(reinterpret_cast<const uint8_t*>(data),
                                        reinterpret_cast<const uint8_t*>(data) + length);
            stream_->Offer(std::move(record));
        }
        return true;
    }
    desc_.Clear();
    if (!formatter_->Describe(&desc_, num_fields, fields, vals)) {
        Error("xbits-logwriter JSON formatter failed");
        return true;
    }
    const auto* bytes = reinterpret_cast<const uint8_t*>(desc_.Bytes());
    std::vector<uint8_t> record(bytes, bytes + desc_.Size());
    stream_->Offer(std::move(record));
    return true; // socket/queue failures never disable or block Zeek logging
}

bool XbitsLogWriter::DoRotate(const char* rotated_path, double open,
                              double close, bool terminating) {
    (void)rotated_path;
    (void)open;
    (void)close;
    (void)terminating;
    // No local files exist; report rotation complete without blocking.
    FinishedRotation();
    return true;
}

bool XbitsLogWriter::DoFlush(double network_time) {
    (void)network_time;
    if (stream_) {
        stream_->Flush();
    }
    return true;
}

bool XbitsLogWriter::DoFinish(double network_time) {
    (void)network_time;
    if (stream_) {
        stream_->Flush();
    }
    return true;
}

bool XbitsLogWriter::DoHeartbeat(double network_time, double current_time) {
    (void)network_time;
    (void)current_time;
    if (stream_) {
        stream_->Flush();
    }
    return true;
}

void ShutdownRuntime() { Runtime::Instance().Shutdown(); }

bool EmitRawPayload(const std::vector<uint8_t>& payload, std::string* error) {
    std::string local_error;
    if (!Runtime::Instance().EmitRaw(payload, local_error)) {
        if (error != nullptr) {
            *error = local_error;
        }
        return false;
    }
    return true;
}

} // namespace xbits::logging::writer
