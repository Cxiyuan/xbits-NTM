#include "tns_protocol.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <string>
#include <utility>

#include "common/unicode.h"

namespace xbits::db::tns {
namespace {

std::uint16_t ReadBe16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

std::uint32_t ReadBe32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}

std::uint32_t ReadLe32(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

std::string UpperAscii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::toupper(c)));
    }
    return out;
}

bool SafeTextValue(std::string_view s, std::size_t max_len) {
    if (s.empty() || s.size() > max_len || !IsValidUtf8(s)) return false;
    for (unsigned char c : s) {
        if (c == 0 || c < 0x20) return false;
    }
    return true;
}

struct DescNode {
    std::string name;
    bool has_value = false;
    std::string value;
    std::vector<DescNode> children;
};

class DescriptorParser {
public:
    explicit DescriptorParser(std::string_view text) : text_(text) {}

    bool Parse(DescNode& out) {
        SkipSpace();
        if (i_ >= text_.size() || text_[i_] != '(') return false;
        if (!ParseNode(out)) return false;
        SkipSpace();
        return i_ == text_.size();
    }

private:
    void SkipSpace() {
        while (i_ < text_.size() && (text_[i_] == ' ' || text_[i_] == '\t' ||
                                      text_[i_] == '\r' || text_[i_] == '\n')) {
            ++i_;
        }
    }

    bool ParseNode(DescNode& node) {
        SkipSpace();
        if (i_ >= text_.size() || text_[i_] != '(') return false;
        ++i_;
        SkipSpace();
        const std::size_t name_start = i_;
        while (i_ < text_.size() && text_[i_] != '=' && text_[i_] != '(' &&
               text_[i_] != ')') {
            ++i_;
        }
        node.name = UpperAscii(text_.substr(name_start, i_ - name_start));
        while (!node.name.empty() && node.name.back() == ' ') node.name.pop_back();
        if (node.name.empty()) return false;
        SkipSpace();
        if (i_ < text_.size() && text_[i_] == '=') {
            ++i_;
            SkipSpace();
            if (i_ < text_.size() && text_[i_] == '(') {
                // A "KEY=(...)" form: treat as children under KEY.
                while (true) {
                    SkipSpace();
                    if (i_ >= text_.size()) return false;
                    if (text_[i_] == ')') { ++i_; break; }
                    if (text_[i_] != '(') return false;
                    DescNode child;
                    if (!ParseNode(child)) return false;
                    node.children.push_back(std::move(child));
                    SkipSpace();
                }
                return true;
            }
            const std::size_t val_start = i_;
            while (i_ < text_.size() && text_[i_] != ')') {
                if (text_[i_] == '(') return false;
                ++i_;
            }
            if (i_ >= text_.size() || text_[i_] != ')') return false;
            node.value = std::string(text_.substr(val_start, i_ - val_start));
            while (!node.value.empty() &&
                   (node.value.back() == ' ' || node.value.back() == '\t')) {
                node.value.pop_back();
            }
            if (!node.value.empty() && node.value.front() == '(') {
                // Unlikely; reject to keep descriptor grammar deterministic.
                return false;
            }
            node.has_value = true;
            ++i_;
            return true;
        }
        // No '=': nested children list.
        while (true) {
            SkipSpace();
            if (i_ >= text_.size()) return false;
            if (text_[i_] == ')') { ++i_; break; }
            if (text_[i_] != '(') return false;
            DescNode child;
            if (!ParseNode(child)) return false;
            node.children.push_back(std::move(child));
        }
        return true;
    }

    std::string_view text_;
    std::size_t i_ = 0;
};

const DescNode* FindChild(const DescNode& node, std::string_view name) {
    for (const auto& child : node.children) {
        if (child.name == name) return &child;
    }
    return nullptr;
}

void SetIfValue(const DescNode* node, std::string& dst, bool& has,
                std::size_t max_len = 256) {
    if (node == nullptr || !node->has_value) return;
    if (!SafeTextValue(node->value, max_len)) return;
    dst = node->value;
    has = true;
}

} // namespace

bool IsKnownTnsType(std::uint8_t type) noexcept {
    switch (type) {
    case kTnsConnect:
    case kTnsAccept:
    case kTnsRefuse:
    case kTnsRedirect:
    case kTnsData:
    case kTnsNull:
    case kTnsAbort:
    case kTnsResend:
    case kTnsMarker:
    case kTnsAttention:
    case kTnsControl:
        return true;
    default:
        return false;
    }
}

TnsFramerError ParseTnsPacket(const std::uint8_t* data, std::size_t size,
                              TnsPacket& out, std::string* detail) {
    out = TnsPacket{};
    if (data == nullptr || size < 8) {
        if (detail) *detail = "short_header";
        return TnsFramerError::kMalformedHeader;
    }
    const std::uint8_t type = data[4];
    if (!IsKnownTnsType(type)) {
        if (detail) *detail = "unknown_tns_type";
        return TnsFramerError::kUnsupportedPacketType;
    }
    const bool data_like = (type == kTnsData || type == kTnsMarker);
    std::uint32_t length = 0;
    if (data_like) {
        length = ReadBe32(data);
    } else {
        length = ReadBe16(data);
    }
    const std::uint32_t min_len = (type == kTnsData) ? 10u : 8u;
    if (length < min_len) {
        if (detail) *detail = "declared_length_too_small";
        return TnsFramerError::kMalformedLength;
    }
    if (length > size) {
        if (detail) *detail = "incomplete_packet";
        return TnsFramerError::kNone; // caller waits for more bytes
    }
    TnsPacket pkt;
    pkt.type = type;
    pkt.raw_packet = data;
    pkt.raw_size = length;
    pkt.payload = data + 8;
    pkt.payload_size = length - 8;
    if (type == kTnsData) {
        pkt.data_flags = ReadBe16(data + 8);
        const std::uint8_t* body = data + 10;
        const std::size_t body_size = length - 10;
        if (body_size >= 4 && body[0] == 0xde && body[1] == 0xad &&
            body[2] == 0xbe && body[3] == 0xef) {
            if (body_size < 6) {
                if (detail) *detail = "short_sns_header";
                return TnsFramerError::kMalformedPayload;
            }
            pkt.is_sns = true;
            pkt.has_data_id = true;
            pkt.sns_data_len = ReadBe16(body + 4);
            if (pkt.sns_data_len < 6 || pkt.sns_data_len > body_size) {
                if (detail) *detail = "bad_sns_length";
                return TnsFramerError::kMalformedLength;
            }
        } else if (body_size >= 1) {
            pkt.has_data_id = true;
            pkt.data_id = body[0];
        }
    }
    out = pkt;
    return TnsFramerError::kNone;
}

bool ParseConnectDescriptor(std::string_view text, ConnectDescriptorInfo& out) {
    // Trim trailing NUL padding if present in connect data.
    while (!text.empty() && text.back() == '\0') text.remove_suffix(1);
    if (text.empty() || text.front() != '(') return false;
    DescNode root;
    DescriptorParser parser(text);
    if (!parser.Parse(root)) return false;
    out.has_descriptor = true;
    const DescNode* connect_data = FindChild(root, "CONNECT_DATA");
    const DescNode* scan_scope = connect_data != nullptr ? connect_data : &root;
    SetIfValue(FindChild(*scan_scope, "SERVICE_NAME"), out.service_name, out.has_service_name);
    SetIfValue(FindChild(*scan_scope, "SID"), out.sid, out.has_sid);
    SetIfValue(FindChild(*scan_scope, "PROGRAM"), out.program, out.has_program);
    SetIfValue(FindChild(*scan_scope, "TERMINAL"), out.terminal, out.has_terminal);
    SetIfValue(FindChild(*scan_scope, "USER"), out.direct_user, out.has_direct_user);
    if (const DescNode* cid = FindChild(*scan_scope, "CID")) {
        std::string cid_program;
        bool has_cid_program = false;
        SetIfValue(FindChild(*cid, "PROGRAM"), cid_program, has_cid_program);
        if (has_cid_program && !out.has_program) {
            out.program = cid_program;
            out.has_program = true;
        }
        SetIfValue(FindChild(*cid, "HOST"), out.client_machine, out.has_client_machine);
        SetIfValue(FindChild(*cid, "USER"), out.os_user, out.has_os_user);
    }
    if (const DescNode* address = FindChild(root, "ADDRESS")) {
        SetIfValue(FindChild(*address, "HOST"), out.address_host, out.has_address_host);
        if (const DescNode* port = FindChild(*address, "PORT");
            port != nullptr && port->has_value) {
            try {
                const int p = std::stoi(port->value);
                if (p > 0 && p <= 65535) {
                    out.address_port = static_cast<std::uint16_t>(p);
                    out.has_address_port = true;
                }
            } catch (...) {
            }
        }
    }
    if (const DescNode* security = FindChild(*scan_scope, "SECURITY")) {
        SetIfValue(FindChild(*security, "ENCRYPTION_LEVEL"), out.encryption_level,
                   out.has_encryption_level, 32);
        if (!out.has_encryption_level) {
            SetIfValue(FindChild(*security, "ENCRYPTION"), out.encryption_level,
                       out.has_encryption_level, 32);
        }
    }
    if (connect_data == nullptr) {
        // REFUSE/REDIRECT may carry ERR/TEXT at DESCRIPTION level.
        if (const DescNode* err = FindChild(root, "ERR"); err != nullptr && err->has_value) {
            out.err_code = err->value;
        }
        if (const DescNode* text_node = FindChild(root, "TEXT");
            text_node != nullptr && text_node->has_value) {
            const auto pos = text_node->value.find("ORA-");
            if (pos != std::string::npos && pos + 9 <= text_node->value.size()) {
                out.err_code = text_node->value.substr(pos, 9);
            }
        }
    }
    return true;
}

bool ParseConnectPacket(const TnsPacket& pkt, ConnectPayloadInfo& out) {
    out = ConnectPayloadInfo{};
    if (pkt.type != kTnsConnect || pkt.raw_packet == nullptr || pkt.raw_size < 8 + 26) {
        return false;
    }
    const std::uint8_t* p = pkt.raw_packet + 8;
    out.version = ReadBe16(p + 0);
    out.compatible_version = ReadBe16(p + 2);
    out.service_options = ReadBe16(p + 4);
    out.sdu = ReadBe16(p + 6);
    out.mtu = ReadBe16(p + 8);
    const std::uint16_t connect_len = ReadBe16(p + 16);
    const std::uint16_t connect_off = ReadBe16(p + 18);
    if (connect_len == 0 || connect_off < 8 ||
        static_cast<std::size_t>(connect_off) + connect_len > pkt.raw_size) {
        return false;
    }
    const std::string_view descriptor(
        reinterpret_cast<const char*>(pkt.raw_packet + connect_off), connect_len);
    if (descriptor.empty() || descriptor.front() != '(') {
        // TTC connect packet inside connect_data is not in the 21c profile yet.
        return false;
    }
    out.descriptor_parsed = ParseConnectDescriptor(descriptor, out.descriptor);
    return out.descriptor_parsed;
}

bool ParseAcceptPacket(const TnsPacket& pkt, AcceptPayloadInfo& out) {
    out = AcceptPayloadInfo{};
    if (pkt.type != kTnsAccept || pkt.raw_packet == nullptr || pkt.raw_size < 8 + 8) {
        return false;
    }
    const std::uint8_t* p = pkt.raw_packet + 8;
    out.version = ReadBe16(p + 0);
    out.service_options = ReadBe16(p + 2);
    out.parsed = true;
    return true;
}

bool ExtractOracleError(const std::uint8_t* data, std::size_t size, OracleError& out) {
    out = OracleError{};
    if (data == nullptr || size < 16) return false;
    bool found = false;
    for (std::size_t pos = 1; pos + 10 <= size; ++pos) {
        if (data[pos] != 'O' || data[pos + 1] != 'R' || data[pos + 2] != 'A' ||
            data[pos + 3] != '-') {
            continue;
        }
        bool digits = true;
        for (int k = 4; k < 9; ++k) {
            if (data[pos + k] < '0' || data[pos + k] > '9') { digits = false; break; }
        }
        if (!digits || data[pos + 9] != ':') continue;
        const std::size_t msg_len = data[pos - 1];
        if (msg_len < 9 || pos + msg_len >= size) continue;
        if (data[pos + msg_len] != 0x1d) continue;
        const std::string code(reinterpret_cast<const char*>(data + pos), 9);
        // Raw error-message payload bytes after the ORA-ddddd: prefix; no
        // trim (leading space/newline bytes are part of the exact payload).
        const std::size_t text_start = pos + 10;
        std::vector<std::uint8_t> msg(data + text_start, data + pos + msg_len);
        if (!found) {
            out.code = code;
            out.message_bytes = std::move(msg);
            out.raw_text.assign(reinterpret_cast<const char*>(data + pos), msg_len);
            found = true;
        } else {
            // Identical repeated blocks keep deterministic values; differing
            // codes/messages each fail closed at their own field.
            if (code != out.code) out.error_code_conflict = true;
            if (msg != out.message_bytes) out.error_message_conflict = true;
        }
        pos += msg_len; // continue scanning in case of a second error block
    }
    return found;
}

bool ParseOpiParams(const std::uint8_t* body, std::size_t body_size,
                    std::size_t offset, std::size_t count,
                    std::vector<OpiParamView>& out) {
    out.clear();
    std::size_t off = offset;
    for (std::size_t idx = 0; idx < count; ++idx) {
        if (off + 5 > body_size) return false;
        const std::uint32_t name_len = ReadLe32(body + off);
        off += 4;
        if (name_len == 0 || name_len > 512 || off >= body_size) return false;
        const std::uint8_t name_check = body[off++];
        if (name_check != name_len || off + name_len > body_size) return false;
        const std::uint8_t* name_ptr = body + off;
        off += name_len;
        if (off + 4 > body_size) return false;
        const std::uint32_t value_len = ReadLe32(body + off);
        off += 4;
        const std::uint8_t* value_ptr = body + off;
        if (value_len > 0) {
            if (value_len > 16384 || off >= body_size) return false;
            const std::uint8_t value_check = body[off++];
            if (value_check != value_len || off + value_len > body_size) return false;
            value_ptr = body + off;
            off += value_len;
        }
        if (off + 4 > body_size) return false;
        off += 4; // 4-byte TTC unused/type padding after value
        std::string_view name(reinterpret_cast<const char*>(name_ptr), name_len);
        while (!name.empty() && name.back() == '\0') name.remove_suffix(1);
        out.push_back(OpiParamView{name, value_ptr, value_len});
    }
    return true;
}

bool ParseClientOpiParamsUntilEnd(const std::uint8_t* body, std::size_t body_size,
                                  std::size_t offset, std::vector<OpiParamView>& out) {
    out.clear();
    std::size_t off = offset;
    while (off + 9 <= body_size) {
        const std::uint32_t name_len = ReadLe32(body + off);
        if (name_len == 0 || name_len > 512 || off + 5 + name_len > body_size) break;
        const std::uint8_t name_check = body[off + 4];
        if (name_check != name_len) break;
        const std::size_t name_pos = off + 5;
        if (name_pos + name_len + 5 > body_size) break;
        const std::uint32_t value_len = ReadLe32(body + name_pos + name_len);
        std::size_t value_pos = name_pos + name_len + 4;
        std::size_t value_data_pos = value_pos;
        if (value_len > 0) {
            if (value_len > 16384 || value_pos >= body_size) break;
            if (body[value_pos] != value_len) break;
            value_data_pos = value_pos + 1;
            if (value_data_pos + value_len + 4 > body_size) break;
        } else {
            if (value_pos + 4 > body_size) break;
        }
        const std::size_t next_off = value_pos +
                                     (value_len > 0 ? 1 + value_len : 0) + 4;
        if (next_off > body_size) break;
        std::string_view name(reinterpret_cast<const char*>(body + name_pos), name_len);
        while (!name.empty() && name.back() == '\0') name.remove_suffix(1);
        out.push_back(OpiParamView{name, body + value_data_pos, value_len});
        off = next_off;
    }
    return !out.empty();
}

bool ParseTtcAuthMessage(const std::uint8_t* body, std::size_t size, TtcAuthMessage& out) {
    out = TtcAuthMessage{};
    if (body == nullptr || size < 52) return false;
    const std::uint8_t call_id = body[0];
    if (call_id != 0x76 && call_id != 0x73) return false;
    out.is_auth_call = true;
    const std::uint8_t user_len = body[50];
    if (user_len == 0 || user_len > 128 || 51u + user_len > size) {
        out.parse_ok = false;
        return false;
    }
    std::string username(reinterpret_cast<const char*>(body + 51), user_len);
    while (!username.empty() && username.back() == '\0') username.pop_back();
    if (!SafeTextValue(username, 256)) return false;
    out.username = std::move(username);
    out.username_ok = true;
    std::vector<OpiParamView> params;
    const std::size_t params_off = 51u + user_len;
    if (!ParseClientOpiParamsUntilEnd(body, size, params_off, params)) {
        out.parse_ok = true;
        return true;
    }
    for (const auto& p : params) {
        std::string name(p.name);
        const bool has_val = p.value != nullptr && p.value_len > 0;
        std::string_view val(reinterpret_cast<const char*>(p.value), p.value_len);
        if (name == "AUTH_TERMINAL" && has_val && val.size() <= 256) {
            std::string s(val);
            while (!s.empty() && s.back() == '\0') s.pop_back();
            if (SafeTextValue(s, 256)) {
                out.terminal = std::move(s);
                out.has_terminal = true;
            }
        } else if (name == "AUTH_PROGRAM_NM" && has_val && val.size() <= 512) {
            std::string s(val);
            while (!s.empty() && s.back() == '\0') s.pop_back();
            if (SafeTextValue(s, 512)) {
                out.program = std::move(s);
                out.has_program = true;
            }
        } else if (name == "AUTH_MACHINE" && has_val && val.size() <= 256) {
            std::string s(val);
            while (!s.empty() && s.back() == '\0') s.pop_back();
            if (SafeTextValue(s, 256)) {
                out.machine = std::move(s);
                out.has_machine = true;
            }
        } else if (name == "AUTH_SESSKEY" || name == "AUTH_PBKDF2_SPEEDY_KEY" ||
                   name == "AUTH_PBKDF2_CSK_SALT" || name == "AUTH_PBKDF2_VGEN_COUNT" ||
                   name == "AUTH_PBKDF2_SDER_COUNT" || name == "AUTH_VFR_DATA" ||
                   name == "AUTH_GLOBALLY_UNIQUE_DBID") {
            out.saw_o5logon_material = true;
            out.saw_password_material = true;
        } else if (name == "AUTH_PASSWORD") {
            out.saw_password_material = true;
        } else if (name.rfind("AUTH_", 0) == 0) {
            // Any other auth material token is dropped; keep only a marker so
            // auth_mechanism never guesses from binary token bytes.
            if (name.find("KRB") != std::string::npos ||
                name.find("KERB") != std::string::npos ||
                name.find("SSL") != std::string::npos ||
                name.find("CERT") != std::string::npos ||
                name.find("OSUSER") != std::string::npos) {
                out.saw_unknown_auth_material = true;
            }
        }
    }
    out.parse_ok = true;
    return true;
}

bool ParseTtcExecuteMessage(const std::uint8_t* body, std::size_t size,
                            TtcExecuteMessage& out) {
    out = TtcExecuteMessage{};
    if (body == nullptr || size < 3 || body[0] != 0x5e) return false;
    if (size < 275) {
        out.malformed = true;
        return false;
    }
    out.call_seq = body[1];
    const std::uint8_t flags = body[2];
    if (flags == 0x61 || flags == 0x21) {
        // 0x61 = query/fetch-capable SQL statement; 0x21 = SQL DML/DDL/TCL
        // and PL/SQL block without bound placeholders (observed on real 21c).
        out.kind = TtcExecuteMessage::Kind::kSql;
    } else if (flags == 0x29) {
        out.kind = TtcExecuteMessage::Kind::kPlsql;
    } else {
        out.kind = TtcExecuteMessage::Kind::kUnsupported;
        return false;
    }
    const std::uint8_t sql_len = body[274];
    if (sql_len == 0 || 275u + sql_len > size) {
        out.malformed = true;
        return false;
    }
    // The 21c TTC v6 profile stores a one-byte SQL length.  A payload longer
    // than 255 bytes cannot be represented without truncation; fail closed as
    // field-decode-unsupported instead of emitting a partial template/hash.
    if (size - 275u > 255u) {
        out.kind = TtcExecuteMessage::Kind::kUnsupported;
        out.malformed = false;
        return false;
    }
    std::string sql(reinterpret_cast<const char*>(body + 275), sql_len);
    if (!sql.empty() && sql.back() == '\0') sql.pop_back();
    // Embedded NUL bytes are not valid SQL text and must fail closed before
    // normalization/hashing can build a present template (and before any
    // invalid Observation could be emitted).
    if (sql.find('\0') != std::string::npos || !IsValidUtf8(sql)) {
        out.malformed = true;
        return false;
    }
    out.sql_text = std::move(sql);
    out.parsed = true;
    return true;
}

bool ParseOpiBanner(const std::uint8_t* body, std::size_t size, std::string& banner) {
    if (body == nullptr || size < 4) return false;
    if (body[0] == 0 || body[0] != body[2]) return false;
    const std::size_t len = body[0];
    if (3 + len > size) return false;
    std::string s(reinterpret_cast<const char*>(body + 3), len);
    while (!s.empty() && s.back() == '\0') s.pop_back();
    if (!IsValidUtf8(s) || s.size() > 4096) return false;
    for (unsigned char c : s) {
        if (c == 0) return false;
    }
    // Banner OPI packets contain printable multiline text; control bytes other
    // than newline/tab are rejected.
    for (unsigned char c : s) {
        if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') return false;
    }
    banner = std::move(s);
    return true;
}

namespace {

bool IsKnownSnsEncryptionAlg(std::uint8_t alg) noexcept {
    switch (alg) {
    case 0x06:
    case 0x08:
    case 0x0A:
    case 0x0B:
    case 0x0C:
    case 0x0F:
    case 0x10:
    case 0x11:
        return true;
    default:
        return false;
    }
}

bool SnsBytesEqual(const std::uint8_t* p, const std::uint8_t* expected,
                   std::size_t n) noexcept {
    for (std::size_t i = 0; i < n; ++i) {
        if (p[i] != expected[i]) return false;
    }
    return true;
}

bool ValidateSnsClientService8(const std::uint8_t* v, std::size_t len) {
    static constexpr std::uint8_t kPrefix[6] = {0x08, 0x00, 0x01, 0x00, 0x00, 0x01};
    static constexpr std::uint8_t kTail[20] = {
        0x01, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00};
    if (len != 34) return false;
    if (!SnsBytesEqual(v, kPrefix, sizeof(kPrefix))) return false;
    if (!SnsBytesEqual(v + 14, kTail, sizeof(kTail))) return false;
    bool session_nonzero = false;
    for (std::size_t i = 6; i < 14; ++i) {
        if (v[i] != 0) session_nonzero = true;
    }
    return session_nonzero;
}

bool ValidateSnsClientService2(const std::uint8_t* v, std::size_t len) {
    static constexpr std::uint8_t kExpected[12] = {
        0x02, 0x00, 0x03, 0xE0, 0xE1, 0x00,
        0x02, 0x00, 0x06, 0xFC, 0xFF, 0x00};
    return len == sizeof(kExpected) &&
           SnsBytesEqual(v, kExpected, sizeof(kExpected));
}

bool ValidateSnsClientEncryptionParam(const std::uint8_t* v, std::size_t len,
                                      bool& has_encryption) {
    // Client encryption type 0x0001 record: [type][level=1][alg][0].
    if (len != 5 || v[0] != 0x01 || v[1] != 0x00 || v[2] != 0x01 ||
        v[4] != 0x00) {
        return false;
    }
    if (!IsKnownSnsEncryptionAlg(v[3])) return false;
    has_encryption = true;
    return true;
}

bool ValidateSnsClientEncryptionList(const std::uint8_t* v, std::size_t len) {
    // Client clear/default type 0x000c list record (no active selection).
    static constexpr std::uint8_t kPrefix[4] = {0x0C, 0x00, 0x01, 0x00};
    static constexpr std::uint8_t kSuffix[4] = {0x02, 0x01, 0x03, 0x00};
    if (len != 16) return false;
    if (!SnsBytesEqual(v, kPrefix, sizeof(kPrefix))) return false;
    if (!SnsBytesEqual(v + 12, kSuffix, sizeof(kSuffix))) return false;
    for (std::size_t i = 4; i < 12; ++i) {
        if (!IsKnownSnsEncryptionAlg(v[i])) return false;
    }
    return true;
}

bool ValidateSnsService6(const std::uint8_t* v, std::size_t len) {
    static constexpr std::uint8_t kExpected[9] = {
        0x06, 0x00, 0x01, 0x00, 0x03, 0x01, 0x04, 0x05, 0x06};
    return len == sizeof(kExpected) &&
           SnsBytesEqual(v, kExpected, sizeof(kExpected));
}

bool ValidateSnsServerService2a(const std::uint8_t* v, std::size_t len) {
    static constexpr std::uint8_t kExpected[24] = {
        0x02, 0x00, 0x06, 0x00, 0x1F, 0x00, 0x0E, 0x00,
        0x01, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x04, 0x00, 0x01, 0x00};
    return len == sizeof(kExpected) &&
           SnsBytesEqual(v, kExpected, sizeof(kExpected));
}

bool ValidateSnsServerService2b(const std::uint8_t* v, std::size_t len) {
    static constexpr std::uint8_t kExpected[6] = {
        0x02, 0x00, 0x06, 0xFB, 0xFF, 0x00};
    return len == sizeof(kExpected) &&
           SnsBytesEqual(v, kExpected, sizeof(kExpected));
}

bool ValidateSnsServerEncryptionParam(const std::uint8_t* v, std::size_t len,
                                      bool& has_encryption) {
    // Server encryption type 0x0001 record: [type][level=2][alg][0];
    // algorithm 0 means disabled/declined.
    if (len != 5 || v[0] != 0x01 || v[1] != 0x00 || v[2] != 0x02 ||
        v[4] != 0x00) {
        return false;
    }
    if (v[3] == 0) return true;
    if (!IsKnownSnsEncryptionAlg(v[3])) return false;
    has_encryption = true;
    return true;
}

bool ValidateSnsServerEmbeddedKeyExchange(const std::uint8_t* v,
                                          std::size_t len) {
    if (len < 8 || v[0] != 0x01 || v[1] != 0x00 || v[2] != 0x02 ||
        v[3] != 0x00) {
        return false;
    }
    std::size_t off = 4;
    int tlv_index = 0;
    while (off < len) {
        if (off + 4 > len) return false;
        const std::size_t item_len = ReadBe16(v + off);
        const std::uint16_t type = ReadBe16(v + off + 2);
        if (item_len == 0 || off + 4 + item_len > len) return false;
        const std::uint8_t* data = v + off + 4;
        switch (tlv_index) {
        case 0:
        case 1: {
            static constexpr std::uint8_t kParam[2] = {0x08, 0x00};
            if (item_len != 2 || type != 3 ||
                !SnsBytesEqual(data, kParam, 2)) {
                return false;
            }
            break;
        }
        case 2:
            // Server KEX parameter block (mostly zero reserved data ending
            // with a non-zero selector observed on real 21c server response).
            if (item_len != 256 || type != 1) return false;
            for (std::size_t i = 0; i < 248; ++i) {
                if (data[i] != 0) return false;
            }
            if (data[255] == 0) return false;
            break;
        case 3: {
            // RFC 3526 2048-bit MODP group (group 14) prime prefix/suffix.
            static constexpr std::uint8_t kPrimeHead[16] = {
                0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34};
            static constexpr std::uint8_t kPrimeTail[16] = {
                0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68,
                0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
            if (item_len != 256 || type != 1) return false;
            if (!SnsBytesEqual(data, kPrimeHead, sizeof(kPrimeHead)) ||
                !SnsBytesEqual(data + 240, kPrimeTail, sizeof(kPrimeTail))) {
                return false;
            }
            break;
        }
        case 4: {
            if (item_len != 256 || type != 1) return false;
            std::uint8_t distinct[256] = {};
            for (std::size_t i = 0; i < item_len; ++i) {
                distinct[data[i]] = 1;
            }
            int count = 0;
            for (std::uint8_t seen : distinct) count += seen;
            if (count < 32) return false;
            break;
        }
        case 5: {
            if (item_len != 20 || type != 1) return false;
            bool nonzero = false;
            bool varied = false;
            for (std::size_t i = 0; i < item_len; ++i) {
                if (data[i] != 0) nonzero = true;
                if (data[i] != data[0]) varied = true;
            }
            if (!nonzero || !varied) return false;
            break;
        }
        default:
            return false;
        }
        off += 4 + item_len;
        ++tlv_index;
    }
    return tlv_index == 6 && off == len;
}

} // namespace

bool ParseSnsNegotiation(const std::uint8_t* body, std::size_t size,
                         SnsNegotiationInfo& out) {
    out = SnsNegotiationInfo{};
    if (body == nullptr || size < 24) return false;
    // Real Oracle 21c SNS header: 4-byte zero version, 2-byte big-endian
    // service count, 2 reserved bytes; encryption negotiation uses 4 records.
    if (body[0] != 0 || body[1] != 0 || body[2] != 0 || body[3] != 0) {
        return false;
    }
    if (body[6] != 0 || body[7] != 0 || ReadBe16(body + 4) != 4) return false;
    static constexpr std::uint8_t kMagic[4] = {0x04, 0x00, 0x05, 0x15};
    std::vector<std::size_t> magics;
    for (std::size_t i = 0; i + 8 <= size; ++i) {
        if (body[i] == kMagic[0] && body[i + 1] == kMagic[1] &&
            body[i + 2] == kMagic[2] && body[i + 3] == kMagic[3]) {
            magics.push_back(i);
            if (magics.size() > 4) return false;
        }
    }
    if (magics.size() != 4 || magics[0] != 16) return false;
    struct ValueView {
        const std::uint8_t* data;
        std::size_t len;
    };
    std::array<ValueView, 4> values{};
    for (std::size_t k = 0; k < magics.size(); ++k) {
        const std::size_t i = magics[k];
        if (i < 8 || i + 8 > size) return false;
        if (k == 0) {
            if (body[i + 4] != 0 || body[i + 5] != 0 ||
                body[i + 6] != 0 || body[i + 7] != 0) {
                return false;
            }
        } else {
            if (body[i + 4] != 0x00 || body[i + 5] != 0x10 ||
                body[i + 6] != 0x00 || body[i + 7] != 0x00) {
                return false;
            }
        }
        const std::uint8_t* preamble = body + i - 8;
        if (preamble[4] != 0 || preamble[5] != 0 ||
            preamble[6] != 0 || preamble[7] != 0 ||
            preamble[1] != 0 || preamble[3] != 0 ||
            preamble[0] < 1 || preamble[0] > 4 ||
            preamble[2] < 1 || preamble[2] > 16) {
            return false;
        }
        const std::size_t start = i + 8;
        const std::size_t end =
            (k + 1 < magics.size()) ? (magics[k + 1] - 8) : size;
        if (end <= start || end > size) return false;
        values[k] = ValueView{body + start, end - start};
    }
    auto type_of = [&](std::size_t k) {
        return static_cast<std::uint16_t>(
            values[k].data[0] |
            (static_cast<std::uint16_t>(values[k].data[1]) << 8));
    };
    // Client offer shape: [0x0008, 0x0002, encryption(1|12), 0x0006].
    if (type_of(0) == 0x0008 && type_of(1) == 0x0002 &&
        (type_of(2) == 0x0001 || type_of(2) == 0x000C) &&
        type_of(3) == 0x0006) {
        if (!ValidateSnsClientService8(values[0].data, values[0].len) ||
            !ValidateSnsClientService2(values[1].data, values[1].len) ||
            !ValidateSnsService6(values[3].data, values[3].len)) {
            return false;
        }
        if (type_of(2) == 0x0001) {
            bool enc = false;
            if (!ValidateSnsClientEncryptionParam(values[2].data,
                                                  values[2].len, enc)) {
                return false;
            }
            out.has_encryption_params = enc;
        } else {
            if (!ValidateSnsClientEncryptionList(values[2].data,
                                                 values[2].len)) {
                return false;
            }
        }
        out.is_client_offer = true;
        out.valid_layout = true;
        return true;
    }
    // Server response shape: [0x0002, 0x0002, 0x0001, 0x0001].
    if (type_of(0) == 0x0002 && type_of(1) == 0x0002 &&
        type_of(2) == 0x0001 && type_of(3) == 0x0001) {
        if (!ValidateSnsServerService2a(values[0].data, values[0].len) ||
            !ValidateSnsServerService2b(values[1].data, values[1].len)) {
            return false;
        }
        bool enc = false;
        if (!ValidateSnsServerEncryptionParam(values[2].data,
                                              values[2].len, enc)) {
            return false;
        }
        out.has_encryption_params = enc;
        // Final server service: either short disable record or full embedded
        // key-exchange TLV stream observed on real 21c wires.
        static constexpr std::uint8_t kServerDisable[4] = {
            0x01, 0x00, 0x02, 0x00};
        if (values[3].len == 4 &&
            SnsBytesEqual(values[3].data, kServerDisable, 4)) {
            out.has_server_key_exchange = false;
        } else if (ValidateSnsServerEmbeddedKeyExchange(values[3].data,
                                                         values[3].len)) {
            out.has_server_key_exchange = true;
        } else {
            return false;
        }
        out.is_server_response = true;
        out.valid_layout = true;
        return true;
    }
    return false;
}

bool ValidateSnsKeyExchange(const std::uint8_t* body, std::size_t size) {
    if (body == nullptr || size != 275) return false;
    // Real 21c services=1 client key-exchange SNS body fixed 18-byte header:
    //   00000000 0001 0000 0300 0100 0000 0001 0000
    static constexpr std::uint8_t kHeader[18] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x03,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00};
    if (!SnsBytesEqual(body, kHeader, sizeof(kHeader))) return false;
    if (body[18] != 0x01) return false;
    // Remaining 256 bytes are the client key-exchange material; reject
    // constant/zero/low-entropy shape-only fillers.
    std::uint8_t distinct[256] = {};
    int distinct_count = 0;
    bool nonzero = false;
    int zero_run = 0;
    int max_zero_run = 0;
    for (std::size_t i = 19; i < size; ++i) {
        if (!distinct[body[i]]) {
            distinct[body[i]] = 1;
            ++distinct_count;
        }
        if (body[i] != 0) {
            nonzero = true;
            zero_run = 0;
        } else {
            ++zero_run;
            if (zero_run > max_zero_run) max_zero_run = zero_run;
        }
    }
    return nonzero && distinct_count >= 32 && max_zero_run <= 4;
}

bool SnsHasEncryptionNegotiation(const std::uint8_t* body, std::size_t size) {
    SnsNegotiationInfo info;
    return ParseSnsNegotiation(body, size, info) &&
           info.has_encryption_params;
}

std::optional<std::string> ClassifySqlClass(std::string_view normalized_template,
                                            TtcExecuteMessage::Kind kind) {
    // v0.3.4 forbids keyword-only SQL classification.  A complete SQL/PLSQL
    // parser is required before sql_class can be present; keep the helper
    // fail-closed until that parser is integrated.
    (void)normalized_template;
    (void)kind;
    return std::nullopt;
}

} // namespace xbits::db::tns
