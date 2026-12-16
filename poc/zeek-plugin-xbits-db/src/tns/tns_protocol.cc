#include "tns_protocol.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <utility>

#include "tns_crypto.h"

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
    if (s.empty() || s.size() > max_len || !ValidUtf8(s)) return false;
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
    for (std::size_t pos = 1; pos + 13 <= size; ++pos) {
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
        if (msg_len < 9 || pos + msg_len > size) continue;
        if (data[pos + msg_len] != 0x1d) continue;
        const std::string code(reinterpret_cast<const char*>(data + pos), 9);
        std::size_t text_start = pos + 10;
        if (text_start < pos + msg_len && data[text_start] == ' ') ++text_start;
        std::vector<std::uint8_t> msg(data + text_start, data + pos + msg_len);
        if (!found) {
            out.code = code;
            out.message_bytes = std::move(msg);
            out.raw_text.assign(reinterpret_cast<const char*>(data + pos), msg_len);
            found = true;
        } else if (msg != out.message_bytes) {
            // Identical repeated blocks keep a deterministic error-message hash;
            // only differing messages make the field ambiguous.
            out.error_message_conflict = true;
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
    std::string sql(reinterpret_cast<const char*>(body + 275), sql_len);
    if (!sql.empty() && sql.back() == '\0') sql.pop_back();
    // Embedded NUL bytes are not valid SQL text and must fail closed before
    // normalization/hashing can build a present template (and before any
    // invalid Observation could be emitted).
    if (sql.find('\0') != std::string::npos || !ValidUtf8(sql)) {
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
    if (!ValidUtf8(s) || s.size() > 4096) return false;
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

bool SnsHasEncryptionNegotiation(const std::uint8_t* body, std::size_t size) {
    if (body == nullptr || size < 20) return false;
    // SNS service parameter records observed on real Oracle 21c wire bytes:
    //   04 00 05 15 <u16 len?> 00 00 <value ...>
    // The value starts with a little-endian service type: 0x0001 = none,
    // 0x000b = native encryption list, 0x0005 = checksum list.
    static constexpr std::uint8_t kMagic[4] = {0x04, 0x00, 0x05, 0x15};
    for (std::size_t i = 0; i + 12 <= size; ++i) {
        if (body[i] != kMagic[0] || body[i + 1] != kMagic[1] ||
            body[i + 2] != kMagic[2] || body[i + 3] != kMagic[3]) {
            continue;
        }
        const std::uint8_t* value = body + i + 8;
        if (i + 10 > size) continue;
        const std::uint16_t service_type =
            static_cast<std::uint16_t>(value[0] | (static_cast<std::uint16_t>(value[1]) << 8));
        if (service_type == 0x000b) {
            return true;
        }
    }
    return false;
}

namespace {

bool TlsVersionAllowed(std::uint8_t major, std::uint8_t minor) noexcept {
    return major == 0x03 && minor >= 0x01 && minor <= 0x04;
}

bool ValidateTlsExtensions(const std::uint8_t* p, std::size_t len) {
    std::size_t off = 0;
    while (off < len) {
        if (off + 4 > len) return false;
        const std::size_t ext_len = ReadBe16(p + off + 2);
        if (off + 4 + ext_len > len) return false;
        off += 4 + ext_len;
    }
    return off == len;
}

bool ValidateTlsClientHello(const std::uint8_t* p, std::size_t len) {
    // legacy_version(2) + random(32) + session_id_len(1) + session_id
    // + cipher_suites_len(2) + cipher_suites + compression_len(1)
    // + compression_methods + optional extensions_len(2) + extensions.
    if (len < 41) return false;
    if (!TlsVersionAllowed(p[0], p[1])) return false;
    std::size_t off = 34;
    const std::size_t session_len = p[off++];
    if (session_len > 32 || off + session_len > len) return false;
    off += session_len;
    if (off + 2 > len) return false;
    const std::size_t cipher_len = ReadBe16(p + off);
    off += 2;
    if (cipher_len < 2 || (cipher_len % 2) != 0 || off + cipher_len > len) {
        return false;
    }
    bool has_nonzero_cipher = false;
    for (std::size_t i = 0; i < cipher_len; i += 2) {
        if (ReadBe16(p + off + i) != 0) has_nonzero_cipher = true;
    }
    if (!has_nonzero_cipher) return false;
    off += cipher_len;
    if (off + 1 > len) return false;
    const std::size_t comp_len = p[off++];
    if (comp_len < 1 || off + comp_len > len) return false;
    off += comp_len;
    if (off < len) {
        if (off + 2 > len) return false;
        const std::size_t ext_len = ReadBe16(p + off);
        off += 2;
        if (off + ext_len != len) return false;
        if (!ValidateTlsExtensions(p + off, ext_len)) return false;
        off += ext_len;
    }
    return off == len;
}

bool ValidateTlsServerHello(const std::uint8_t* p, std::size_t len) {
    // legacy_version(2) + random(32) + session_id_len(1) + session_id
    // + cipher_suite(2) + compression_method(1) + optional extensions.
    if (len < 38) return false;
    if (!TlsVersionAllowed(p[0], p[1])) return false;
    std::size_t off = 34;
    const std::size_t session_len = p[off++];
    if (session_len > 32 || off + session_len > len) return false;
    off += session_len;
    if (off + 3 > len) return false;
    if (ReadBe16(p + off) == 0) return false;
    off += 2;
    if (p[off++] != 0) return false; // legacy compression method must be null
    if (off < len) {
        if (off + 2 > len) return false;
        const std::size_t ext_len = ReadBe16(p + off);
        off += 2;
        if (off + ext_len != len) return false;
        if (!ValidateTlsExtensions(p + off, ext_len)) return false;
        off += ext_len;
    }
    return off == len;
}

} // namespace

TlsObservation InspectTlsBytes(const std::uint8_t* data, std::size_t size) {
    TlsObservation out;
    if (data == nullptr || size == 0) return out;
    if (size < 5) {
        const std::uint8_t b0 = data[0];
        if (b0 >= 0x14 && b0 <= 0x17) {
            out.looks_like_tls = true;
            out.incomplete = true;
        }
        return out;
    }
    std::size_t off = 0;
    bool saw_any = false;
    while (off < size) {
        if (off + 5 > size) {
            if (saw_any) out.incomplete = true;
            break;
        }
        const std::uint8_t rec_type = data[off];
        if (rec_type < 0x14 || rec_type > 0x17) {
            if (!saw_any) return TlsObservation{};
            out.malformed = true;
            break;
        }
        const std::uint8_t ver_major = data[off + 1];
        const std::uint8_t ver_minor = data[off + 2];
        if (!TlsVersionAllowed(ver_major, ver_minor)) {
            if (!saw_any) return TlsObservation{};
            out.malformed = true;
            break;
        }
        const std::size_t rec_len = ReadBe16(data + off + 3);
        if (rec_len > 18432) {
            out.looks_like_tls = true;
            out.malformed = true;
            break;
        }
        saw_any = true;
        out.looks_like_tls = true;
        if (off + 5 + rec_len > size) {
            out.incomplete = true;
            break;
        }
        const std::uint8_t* payload = data + off + 5;
        if (rec_type == 0x16) { // handshake
            std::size_t hp = 0;
            while (hp < rec_len) {
                if (hp + 4 > rec_len) {
                    out.incomplete = true;
                    break;
                }
                const std::uint8_t hs_type = payload[hp];
                const std::size_t hs_len =
                    (static_cast<std::size_t>(payload[hp + 1]) << 16) |
                    (static_cast<std::size_t>(payload[hp + 2]) << 8) |
                    payload[hp + 3];
                if (hp + 4 + hs_len > rec_len) {
                    out.incomplete = true;
                    break;
                }
                const std::uint8_t* hs_body = payload + hp + 4;
                if (hs_type == 1) {
                    if (!ValidateTlsClientHello(hs_body, hs_len)) {
                        out.malformed = true;
                        break;
                    }
                    out.saw_client_hello = true;
                } else if (hs_type == 2) {
                    if (!ValidateTlsServerHello(hs_body, hs_len)) {
                        out.malformed = true;
                        break;
                    }
                    out.saw_server_hello = true;
                } else if (hs_type == 20) {
                    out.saw_encrypted_records = true;
                }
                hp += 4 + hs_len;
            }
            if (out.malformed) break;
        } else if (rec_type == 0x14) { // ChangeCipherSpec
            out.saw_encrypted_records = true;
        } else if (rec_type == 0x17) { // ApplicationData
            out.saw_encrypted_records = true;
        }
        off += 5 + rec_len;
    }
    return out;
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
