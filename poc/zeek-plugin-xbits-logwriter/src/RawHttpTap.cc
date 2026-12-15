#include "RawHttpTap.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>

#include "XbitsLogWriter.h"
#include "zeek/Conn.h"
#include "zeek/Event.h"
#include "zeek/EventRegistry.h"
#include "zeek/Val.h"

namespace xbits::plugin::rawhttp {

namespace {

constexpr size_t kMaxPendingBytes = 1024 * 1024;
constexpr size_t kMaxHeaderBlockBytes = 1024 * 1024;

bool IsHttpMethodChar(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

bool IsKnownHttpMethodPrefix(const uint8_t* data, size_t len) {
    static const char* kMethods[] = {
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT",
        "TRACE", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK",
        "UNLOCK", "POLL", "REPORT", "SUBSCRIBE", "BMOVE", "SEARCH", "QUERY",
    };
    if (len == 0) {
        return true;
    }
    bool any_prefix = false;
    for (const char* method : kMethods) {
        const size_t mlen = std::strlen(method);
        if (len <= mlen && std::memcmp(data, method, len) == 0) {
            any_prefix = true;
            if (len == mlen) {
                // Exact method; require the following byte to be a space in caller.
                return true;
            }
        }
    }
    return any_prefix;
}

std::string ToLowerAscii(std::string value) {
    for (char& c : value) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u >= 'A' && u <= 'Z') {
            c = static_cast<char>(u - 'A' + 'a');
        }
    }
    return value;
}

std::string TrimAscii(const std::string& value) {
    size_t begin = 0;
    size_t end = value.size();
    while (begin < end && (value[begin] == ' ' || value[begin] == '\t' ||
                           value[begin] == '\r' || value[begin] == '\n')) {
        ++begin;
    }
    while (end > begin && (value[end - 1] == ' ' || value[end - 1] == '\t' ||
                           value[end - 1] == '\r' || value[end - 1] == '\n')) {
        --end;
    }
    return value.substr(begin, end - begin);
}

struct ParsedHeaders {
    bool is_response = false;
    std::string method;
    int status_code = 0;
    bool has_content_length = false;
    uint64_t content_length = 0;
    bool chunked = false;
};

ParsedHeaders ParseHeaderBlock(const std::vector<uint8_t>& block) {
    ParsedHeaders out;
    const std::string text(reinterpret_cast<const char*>(block.data()), block.size());
    size_t pos = 0;
    auto next_line = [&](std::string& line) -> bool {
        if (pos >= text.size()) {
            return false;
        }
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) {
            line = text.substr(pos);
            pos = text.size();
        } else {
            line = text.substr(pos, end - pos);
            pos = end + 1;
        }
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        return true;
    };

    std::string start;
    if (!next_line(start)) {
        return out;
    }
    if (start.rfind("HTTP/", 0) == 0) {
        out.is_response = true;
        const size_t sp = start.find(' ');
        if (sp != std::string::npos) {
            size_t idx = sp + 1;
            while (idx < start.size() && std::isspace(static_cast<unsigned char>(start[idx]))) {
                ++idx;
            }
            int code = 0;
            while (idx < start.size() && std::isdigit(static_cast<unsigned char>(start[idx])) && code < 1000) {
                code = code * 10 + (start[idx] - '0');
                ++idx;
            }
            out.status_code = code;
        }
    } else {
        const size_t sp = start.find(' ');
        out.method = start.substr(0, sp == std::string::npos ? start.size() : sp);
    }

    std::string current_name;
    std::string current_value;
    auto commit_header = [&]() {
        if (current_name.empty()) {
            current_name.clear();
            current_value.clear();
            return;
        }
        const std::string name = ToLowerAscii(current_name);
        if (name == "content-length") {
            const std::string trimmed = TrimAscii(current_value);
            if (!trimmed.empty()) {
                uint64_t value = 0;
                bool ok = true;
                for (char c : trimmed) {
                    if (c < '0' || c > '9') {
                        ok = false;
                        break;
                    }
                    value = value * 10 + static_cast<uint64_t>(c - '0');
                }
                if (ok) {
                    out.has_content_length = true;
                    out.content_length = value;
                }
            }
        } else if (name == "transfer-encoding") {
            if (ToLowerAscii(current_value).find("chunked") != std::string::npos) {
                out.chunked = true;
            }
        }
        current_name.clear();
        current_value.clear();
    };

    std::string line;
    while (next_line(line)) {
        if (line.empty()) {
            break;
        }
        if ((line[0] == ' ' || line[0] == '\t') && !current_name.empty()) {
            // Obsolete line folding: continuation belongs to the previous value.
            current_value += " ";
            current_value += TrimAscii(line);
            continue;
        }
        commit_header();
        const size_t colon = line.find(':');
        if (colon == std::string::npos) {
            continue;
        }
        current_name = TrimAscii(line.substr(0, colon));
        current_value = TrimAscii(line.substr(colon + 1));
    }
    commit_header();
    return out;
}

} // namespace

void RawHttpTap::Init() {}

void RawHttpTap::Done() {}

void RawHttpTap::ResetConnectionState() {
    orig_ = DirectionState {};
    resp_ = DirectionState {};
    request_methods_.clear();
    saw_syn_ = false;
    raw_line_cursor_ = 0;
}

void RawHttpTap::TapPacket(const zeek::Packet& pkt,
                           zeek::packet_analysis::PacketAction action,
                           zeek::packet_analysis::SkipReason skip_reason) {
    (void)skip_reason;
    if (action != zeek::packet_analysis::PacketAction::Deliver) {
        return;
    }
    if (!pkt.ip_hdr) {
        return;
    }
    const uint8_t* tcp = pkt.ip_hdr->Payload();
    if (tcp == nullptr) {
        return;
    }
    const size_t header_offset =
        static_cast<size_t>(reinterpret_cast<const uint8_t*>(tcp) - pkt.data);
    if (header_offset >= pkt.cap_len) {
        return;
    }
    const size_t available = pkt.cap_len - header_offset;
    size_t ip_payload_len = static_cast<size_t>(pkt.ip_hdr->PayloadLen());
    if (ip_payload_len == 0 || ip_payload_len > available) {
        ip_payload_len = available;
    }
    if (ip_payload_len < 20) {
        return;
    }
    const size_t tcp_hdr_len = static_cast<size_t>((tcp[12] >> 4) & 0x0f) * 4;
    if (tcp_hdr_len < 20 || tcp_hdr_len > ip_payload_len) {
        return;
    }
    const uint32_t seq = (static_cast<uint32_t>(tcp[4]) << 24) |
                         (static_cast<uint32_t>(tcp[5]) << 16) |
                         (static_cast<uint32_t>(tcp[6]) << 8) |
                         static_cast<uint32_t>(tcp[7]);
    const uint8_t flags = tcp[13];
    const bool syn = (flags & 0x02) != 0;
    const bool ack = (flags & 0x10) != 0;
    const bool fin = (flags & 0x01) != 0;
    const bool rst = (flags & 0x04) != 0;
    const uint8_t* payload = tcp + tcp_hdr_len;
    const size_t payload_len = ip_payload_len - tcp_hdr_len;
    Feed(pkt.is_orig, seq, payload, payload_len, syn, ack, fin, rst);
}

void RawHttpTap::Feed(bool is_orig, uint32_t seq, const uint8_t* data, size_t len,
                      bool syn, bool ack, bool fin, bool rst) {
    if (syn && !ack) {
        if (saw_syn_ || orig_.seq_initialized || resp_.seq_initialized) {
            ResetConnectionState();
        }
        saw_syn_ = true;
        DirectionState& state = is_orig ? orig_ : resp_;
        state.seq_initialized = true;
        state.initial_seq = seq;
        state.next_seq = seq + 1;
    }
    if (len == 0 || data == nullptr) {
        if (rst) {
            ResetConnectionState();
        }
        (void)fin;
        return;
    }
    DirectionState& state = is_orig ? orig_ : resp_;
    if (!state.seq_initialized) {
        state.seq_initialized = true;
        state.initial_seq = seq;
        state.next_seq = seq;
    }

    // Insert into the out-of-order map, ignoring pure duplicates/overlaps.
    int32_t rel = static_cast<int32_t>(seq - state.next_seq);
    if (rel > 0) {
        if (state.buffered_bytes + len > kMaxPendingBytes) {
            state.phase = Phase::Ignore;
            state.buffer.clear();
            state.out_of_order.clear();
            state.buffered_bytes = 0;
            return;
        }
        auto it = state.out_of_order.find(seq);
        if (it == state.out_of_order.end()) {
            state.out_of_order.emplace(seq, std::vector<uint8_t>(data, data + len));
            state.buffered_bytes += len;
        } else if (it->second.size() < len) {
            state.buffered_bytes += len - it->second.size();
            it->second.assign(data, data + len);
        }
        return;
    }

    // seq <= next_seq: trim bytes already consumed.
    const int32_t end_rel = static_cast<int32_t>(seq + static_cast<uint32_t>(len) - state.next_seq);
    if (end_rel <= 0) {
        return;
    }
    const size_t skip = static_cast<size_t>(state.next_seq - seq);
    Consume(is_orig, data + skip, len - skip);
    state.next_seq += static_cast<uint32_t>(len - skip);

    // Drain any contiguous chunks that were waiting.
    while (!state.out_of_order.empty()) {
        auto it = state.out_of_order.begin();
        const int32_t diff = static_cast<int32_t>(it->first - state.next_seq);
        if (diff > 0) {
            break;
        }
        std::vector<uint8_t> chunk = std::move(it->second);
        const uint32_t chunk_seq = it->first;
        const size_t chunk_len = chunk.size();
        state.buffered_bytes -= chunk_len;
        state.out_of_order.erase(it);
        const int32_t end_diff =
            static_cast<int32_t>(chunk_seq + static_cast<uint32_t>(chunk_len) - state.next_seq);
        if (end_diff <= 0) {
            continue;
        }
        const size_t chunk_skip = static_cast<size_t>(state.next_seq - chunk_seq);
        Consume(is_orig, chunk.data() + chunk_skip, chunk_len - chunk_skip);
        state.next_seq += static_cast<uint32_t>(chunk_len - chunk_skip);
    }
}

void RawHttpTap::Consume(bool is_orig, const uint8_t* data, size_t len) {
    DirectionState& state = is_orig ? orig_ : resp_;
    if (state.phase == Phase::Ignore || len == 0) {
        return;
    }
    state.buffer.insert(state.buffer.end(), data, data + len);
    if (state.buffer.size() > kMaxPendingBytes) {
        state.phase = Phase::Ignore;
        state.buffer.clear();
        return;
    }
    ProcessBuffer(is_orig);
}

void RawHttpTap::ProcessBuffer(bool is_orig) {
    DirectionState& state = is_orig ? orig_ : resp_;
    bool progress = true;
    while (progress) {
        progress = false;
        switch (state.phase) {
            case Phase::Detect: {
                if (state.buffer.empty()) {
                    return;
                }
                // Validate the full first line before treating a stream as HTTP.
                // This prevents arbitrary TCP bytes (e.g. "hello world") from
                // being emitted as raw "HTTP header blocks".
                size_t nl = std::string::npos;
                for (size_t i = 0; i < state.buffer.size(); ++i) {
                    if (state.buffer[i] == '\n') {
                        nl = i;
                        break;
                    }
                }
                if (nl == std::string::npos) {
                    if (state.buffer.size() > 256) {
                        state.phase = Phase::Ignore;
                        state.buffer.clear();
                    }
                    return;
                }
                size_t line_end = nl;
                if (line_end > 0 && state.buffer[line_end - 1] == '\r') {
                    --line_end;
                }
                const uint8_t* line = state.buffer.data();
                bool valid = false;
                if (line_end >= 12 && std::memcmp(line, "HTTP/", 5) == 0) {
                    // HTTP/x.y SP DDD ...
                    valid = line_end >= 12 && line[5] >= '0' && line[5] <= '9' &&
                            line[6] == '.' && line[7] >= '0' && line[7] <= '9' &&
                            line[8] == ' ' && line[9] >= '0' && line[9] <= '9' &&
                            line[10] >= '0' && line[10] <= '9' &&
                            line[11] >= '0' && line[11] <= '9';
                } else {
                    // METHOD SP target SP HTTP/x.y
                    size_t s1 = std::string::npos;
                    size_t s2 = std::string::npos;
                    for (size_t i = 0; i < line_end; ++i) {
                        if (line[i] == ' ') {
                            if (s1 == std::string::npos) {
                                s1 = i;
                            } else {
                                s2 = i;
                                break;
                            }
                        }
                    }
                    if (s1 != std::string::npos && s2 != std::string::npos &&
                        s1 > 0 && s1 <= 16 && s2 > s1 + 1 &&
                        line_end >= s2 + 9 &&
                        std::memcmp(line + s2 + 1, "HTTP/", 5) == 0) {
                        bool method_ok = true;
                        for (size_t i = 0; i < s1; ++i) {
                            const unsigned char c = line[i];
                            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
                                method_ok = false;
                                break;
                            }
                        }
                        char v5 = static_cast<char>(line[s2 + 6]);
                        char v6 = static_cast<char>(line[s2 + 7]);
                        char v7 = static_cast<char>(line[s2 + 8]);
                        valid = method_ok && v5 >= '0' && v5 <= '9' && v6 == '.' &&
                                v7 >= '0' && v7 <= '9';
                    }
                }
                if (!valid) {
                    state.phase = Phase::Ignore;
                    state.buffer.clear();
                    return;
                }
                state.phase = Phase::Headers;
                progress = true;
                break;
            }
            case Phase::Headers: {
                size_t end_pos = std::string::npos;
                size_t term_len = 0;
                for (size_t i = 0; i + 3 < state.buffer.size(); ++i) {
                    if (state.buffer[i] == '\r' && state.buffer[i + 1] == '\n' &&
                        state.buffer[i + 2] == '\r' && state.buffer[i + 3] == '\n') {
                        end_pos = i + 4;
                        term_len = 4;
                        break;
                    }
                }
                if (end_pos == std::string::npos) {
                    for (size_t i = 0; i + 1 < state.buffer.size(); ++i) {
                        if (state.buffer[i] == '\n' && state.buffer[i + 1] == '\n') {
                            end_pos = i + 2;
                            term_len = 2;
                            break;
                        }
                    }
                }
                (void)term_len;
                if (end_pos == std::string::npos) {
                    if (state.buffer.size() > kMaxHeaderBlockBytes) {
                        state.phase = Phase::Ignore;
                        state.buffer.clear();
                    }
                    return;
                }
                std::vector<uint8_t> block(state.buffer.begin(),
                                           state.buffer.begin() + static_cast<long>(end_pos));
                state.buffer.erase(state.buffer.begin(),
                                   state.buffer.begin() + static_cast<long>(end_pos));
                HandleHeaderBlock(is_orig, block);
                if (state.phase == Phase::Ignore) {
                    state.buffer.clear();
                    return;
                }
                if (state.phase != Phase::Headers && state.phase != Phase::Detect) {
                    progress = true;
                } else if (state.phase == Phase::Detect) {
                    progress = true;
                }
                break;
            }
            case Phase::FixedBody: {
                if (state.buffer.empty()) {
                    return;
                }
                const size_t take = static_cast<size_t>(
                    std::min<uint64_t>(state.body_remaining, state.buffer.size()));
                state.buffer.erase(state.buffer.begin(),
                                   state.buffer.begin() + static_cast<long>(take));
                state.body_remaining -= take;
                if (state.body_remaining == 0) {
                    state.phase = Phase::Detect;
                    progress = true;
                }
                break;
            }
            case Phase::ChunkSize: {
                size_t nl = std::string::npos;
                for (size_t i = 0; i < state.buffer.size(); ++i) {
                    if (state.buffer[i] == '\n') {
                        nl = i;
                        break;
                    }
                }
                if (nl == std::string::npos) {
                    if (state.buffer.size() > 64) {
                        state.phase = Phase::Ignore;
                        state.buffer.clear();
                    }
                    return;
                }
                size_t end = nl;
                if (end > 0 && state.buffer[end - 1] == '\r') {
                    --end;
                }
                uint64_t value = 0;
                bool any = false;
                bool ok = true;
                for (size_t i = 0; i < end; ++i) {
                    const char c = static_cast<char>(state.buffer[i]);
                    if (c == ';' || c == ' ' || c == '\t') {
                        break;
                    }
                    int digit = -1;
                    if (c >= '0' && c <= '9') digit = c - '0';
                    else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
                    else { ok = false; break; }
                    value = value * 16 + static_cast<uint64_t>(digit);
                    any = true;
                    if (value > (1ULL << 40)) { ok = false; break; }
                }
                state.buffer.erase(state.buffer.begin(),
                                   state.buffer.begin() + static_cast<long>(nl + 1));
                if (!ok || !any) {
                    state.phase = Phase::Ignore;
                    state.buffer.clear();
                    return;
                }
                if (value == 0) {
                    state.phase = Phase::ChunkTrailers;
                } else {
                    state.chunk_remaining = value;
                    state.phase = Phase::ChunkData;
                }
                progress = true;
                break;
            }
            case Phase::ChunkData: {
                if (state.buffer.empty()) {
                    return;
                }
                const size_t take = static_cast<size_t>(
                    std::min<uint64_t>(state.chunk_remaining, state.buffer.size()));
                state.buffer.erase(state.buffer.begin(),
                                   state.buffer.begin() + static_cast<long>(take));
                state.chunk_remaining -= take;
                if (state.chunk_remaining == 0) {
                    state.phase = Phase::ChunkCrlf;
                    progress = true;
                }
                break;
            }
            case Phase::ChunkCrlf: {
                if (state.buffer.size() < 2) {
                    return;
                }
                if (state.buffer[0] == '\r' && state.buffer[1] == '\n') {
                    state.buffer.erase(state.buffer.begin(), state.buffer.begin() + 2);
                    state.phase = Phase::ChunkSize;
                    progress = true;
                } else if (state.buffer[0] == '\n') {
                    state.buffer.erase(state.buffer.begin());
                    state.phase = Phase::ChunkSize;
                    progress = true;
                } else {
                    state.phase = Phase::Ignore;
                    state.buffer.clear();
                }
                break;
            }
            case Phase::ChunkTrailers: {
                if (state.buffer.empty()) {
                    return;
                }
                if (state.buffer[0] == '\r') {
                    if (state.buffer.size() < 2) return;
                    if (state.buffer[1] == '\n') {
                        state.buffer.erase(state.buffer.begin(), state.buffer.begin() + 2);
                        state.phase = Phase::Detect;
                        progress = true;
                    } else {
                        state.phase = Phase::Ignore;
                        state.buffer.clear();
                    }
                    break;
                }
                if (state.buffer[0] == '\n') {
                    state.buffer.erase(state.buffer.begin());
                    state.phase = Phase::Detect;
                    progress = true;
                    break;
                }
                size_t end_pos = std::string::npos;
                for (size_t i = 0; i + 3 < state.buffer.size(); ++i) {
                    if (state.buffer[i] == '\r' && state.buffer[i + 1] == '\n' &&
                        state.buffer[i + 2] == '\r' && state.buffer[i + 3] == '\n') {
                        end_pos = i + 4;
                        break;
                    }
                }
                if (end_pos == std::string::npos) {
                    if (state.buffer.size() > 65536) {
                        state.phase = Phase::Ignore;
                        state.buffer.clear();
                    }
                    return;
                }
                state.buffer.erase(state.buffer.begin(),
                                   state.buffer.begin() + static_cast<long>(end_pos));
                state.phase = Phase::Detect;
                progress = true;
                break;
            }
            case Phase::Ignore:
                state.buffer.clear();
                return;
        }
    }
}

std::string RawHttpTap::ResolveUid() {
    if (!uid_.empty()) {
        return uid_;
    }
    if (conn_ != nullptr) {
        const zeek::UID uid = conn_->GetUID();
        if (static_cast<bool>(uid)) {
            uid_ = uid.Base62("C");
        }
    }
    return uid_;
}

void RawHttpTap::EmitRawBlockEvent(bool is_orig, uint64_t line_start, uint64_t line_end) {
    if (zeek::event_registry == nullptr) {
        return;
    }
    zeek::EventHandler* handler =
        zeek::event_registry->Lookup("XbitsHttpStructured::xbits_http_raw_block");
    if (handler == nullptr || !(*handler)) {
        return;
    }
    const std::string uid = ResolveUid();
    if (uid.empty()) {
        return;
    }
    zeek::event_mgr.Enqueue(
        zeek::EventHandlerPtr(handler),
        zeek::make_intrusive<zeek::StringVal>(uid),
        zeek::make_intrusive<zeek::BoolVal>(is_orig ? 1 : 0),
        zeek::make_intrusive<zeek::CountVal>(line_start),
        zeek::make_intrusive<zeek::CountVal>(line_end));
}

void RawHttpTap::HandleHeaderBlock(bool is_orig, const std::vector<uint8_t>& block) {
    if (block.empty()) {
        return;
    }
    // Emit the exact header block bytes (request/status line through the blank
    // line), before parsing body framing for subsequent pipelined messages.
    std::string error;
    xbits::logging::writer::EmitRawPayload(block, &error);
    // Account the real raw block lines for structured http.raw_ref.line_range:
    // every physical line including folded continuations, credential headers,
    // 1xx interim responses and the terminating blank line is one line.
    uint64_t lines = 0;
    for (uint8_t byte : block) {
        if (byte == '\n') {
            ++lines;
        }
    }
    if (lines == 0) {
        lines = 1;
    }
    const uint64_t line_start = raw_line_cursor_ + 1;
    const uint64_t line_end = raw_line_cursor_ + lines;
    raw_line_cursor_ = line_end;
    EmitRawBlockEvent(is_orig, line_start, line_end);

    const ParsedHeaders parsed = ParseHeaderBlock(block);
    DirectionState& state = is_orig ? orig_ : resp_;
    if (!parsed.is_response) {
        request_methods_.push_back(parsed.method);
        if (parsed.chunked) {
            state.phase = Phase::ChunkSize;
        } else if (parsed.has_content_length && parsed.content_length > 0) {
            state.body_remaining = parsed.content_length;
            state.phase = Phase::FixedBody;
        } else {
            state.phase = Phase::Detect;
        }
        return;
    }

    std::string request_method;
    if (parsed.status_code >= 100 && parsed.status_code <= 199) {
        // Informational response; request method stays queued.
        state.phase = Phase::Detect;
        return;
    }
    if (!request_methods_.empty()) {
        request_method = request_methods_.front();
        request_methods_.pop_front();
    }
    const bool no_body_status = parsed.status_code == 204 || parsed.status_code == 304;
    if (no_body_status || request_method == "HEAD") {
        state.phase = Phase::Detect;
    } else if (request_method == "CONNECT" && parsed.status_code >= 200 &&
               parsed.status_code <= 299) {
        state.phase = Phase::Ignore;
        state.buffer.clear();
    } else if (parsed.chunked) {
        state.phase = Phase::ChunkSize;
    } else if (parsed.has_content_length && parsed.content_length > 0) {
        state.body_remaining = parsed.content_length;
        state.phase = Phase::FixedBody;
    } else if (parsed.has_content_length && parsed.content_length == 0) {
        state.phase = Phase::Detect;
    } else {
        // Response body delimited by connection close: there can be no
        // additional header block on this direction.
        state.phase = Phase::Ignore;
        state.buffer.clear();
    }
}

} // namespace xbits::plugin::rawhttp
