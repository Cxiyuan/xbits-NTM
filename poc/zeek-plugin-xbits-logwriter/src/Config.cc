#include "Config.h"

#include <cctype>
#include <cmath>
#include <fstream>
#include <map>
#include <sstream>
#include <vector>

namespace xbits::logwriter {

namespace {

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string string;
    std::vector<JsonValue> array;
    std::map<std::string, JsonValue> object;
};

class JsonParser {
public:
    explicit JsonParser(const std::string& input) : input_(input) {}

    bool Parse(JsonValue& out, std::string& error) {
        SkipWs();
        if (!ParseValue(out, error)) {
            return false;
        }
        SkipWs();
        if (pos_ != input_.size()) {
            error = "trailing data after JSON value";
            return false;
        }
        return true;
    }

private:
    void SkipWs() {
        while (pos_ < input_.size() &&
               (input_[pos_] == ' ' || input_[pos_] == '\t' || input_[pos_] == '\n' ||
                input_[pos_] == '\r')) {
            ++pos_;
        }
    }

    bool ParseString(std::string& out, std::string& error) {
        if (pos_ >= input_.size() || input_[pos_] != '"') {
            error = "expected string";
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < input_.size()) {
            char c = input_[pos_++];
            if (c == '"') {
                return true;
            }
            if (c != '\\') {
                if (static_cast<unsigned char>(c) < 0x20) {
                    error = "unescaped control character in string";
                    return false;
                }
                out.push_back(c);
                continue;
            }
            if (pos_ >= input_.size()) {
                error = "unterminated escape sequence";
                return false;
            }
            char esc = input_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > input_.size()) {
                        error = "short unicode escape";
                        return false;
                    }
                    unsigned int code = 0;
                    for (int i = 0; i < 4; ++i) {
                        char h = input_[pos_++];
                        code <<= 4;
                        if (h >= '0' && h <= '9') {
                            code |= static_cast<unsigned int>(h - '0');
                        } else if (h >= 'a' && h <= 'f') {
                            code |= static_cast<unsigned int>(h - 'a' + 10);
                        } else if (h >= 'A' && h <= 'F') {
                            code |= static_cast<unsigned int>(h - 'A' + 10);
                        } else {
                            error = "invalid unicode escape";
                            return false;
                        }
                    }
                    if (code <= 0x7F) {
                        out.push_back(static_cast<char>(code));
                    } else if (code <= 0x7FF) {
                        out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    }
                    break;
                }
                default:
                    error = "invalid escape sequence";
                    return false;
            }
        }
        error = "unterminated string";
        return false;
    }

    bool ParseNumber(JsonValue& out, std::string& error) {
        const size_t start = pos_;
        if (pos_ < input_.size() && input_[pos_] == '-') {
            ++pos_;
        }
        if (pos_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
            error = "invalid number";
            return false;
        }
        if (input_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < input_.size() &&
                   std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                ++pos_;
            }
        }
        if (pos_ < input_.size() && input_[pos_] == '.') {
            ++pos_;
            if (pos_ >= input_.size() ||
                !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                error = "invalid fraction";
                return false;
            }
            while (pos_ < input_.size() &&
                   std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                ++pos_;
            }
        }
        if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= input_.size() ||
                !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                error = "invalid exponent";
                return false;
            }
            while (pos_ < input_.size() &&
                   std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                ++pos_;
            }
        }
        try {
            out.type = JsonValue::Type::Number;
            out.number = std::stod(input_.substr(start, pos_ - start));
        } catch (...) {
            error = "number out of range";
            return false;
        }
        return true;
    }

    bool ParseValue(JsonValue& out, std::string& error) {
        SkipWs();
        if (pos_ >= input_.size()) {
            error = "unexpected end of JSON";
            return false;
        }
        char c = input_[pos_];
        if (c == '{') {
            ++pos_;
            out.type = JsonValue::Type::Object;
            SkipWs();
            if (pos_ < input_.size() && input_[pos_] == '}') {
                ++pos_;
                return true;
            }
            while (true) {
                SkipWs();
                std::string key;
                if (!ParseString(key, error)) {
                    return false;
                }
                if (out.object.count(key) != 0) {
                    error = "duplicate object key: " + key;
                    return false;
                }
                SkipWs();
                if (pos_ >= input_.size() || input_[pos_] != ':') {
                    error = "expected ':' after object key";
                    return false;
                }
                ++pos_;
                JsonValue value;
                if (!ParseValue(value, error)) {
                    return false;
                }
                out.object.emplace(std::move(key), std::move(value));
                SkipWs();
                if (pos_ >= input_.size()) {
                    error = "unterminated object";
                    return false;
                }
                if (input_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (input_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                error = "expected ',' or '}' in object";
                return false;
            }
        }
        if (c == '[') {
            ++pos_;
            out.type = JsonValue::Type::Array;
            SkipWs();
            if (pos_ < input_.size() && input_[pos_] == ']') {
                ++pos_;
                return true;
            }
            while (true) {
                JsonValue value;
                if (!ParseValue(value, error)) {
                    return false;
                }
                out.array.push_back(std::move(value));
                SkipWs();
                if (pos_ >= input_.size()) {
                    error = "unterminated array";
                    return false;
                }
                if (input_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (input_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                error = "expected ',' or ']' in array";
                return false;
            }
        }
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return ParseString(out.string, error);
        }
        if (c == 't' && input_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out.type = JsonValue::Type::Bool;
            out.boolean = true;
            return true;
        }
        if (c == 'f' && input_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out.type = JsonValue::Type::Bool;
            out.boolean = false;
            return true;
        }
        if (c == 'n' && input_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out.type = JsonValue::Type::Null;
            return true;
        }
        return ParseNumber(out, error);
    }

    const std::string& input_;
    size_t pos_ = 0;
};

bool GetString(const JsonValue& obj, const std::string& key, std::string& out,
               std::string& error) {
    auto it = obj.object.find(key);
    if (it == obj.object.end()) {
        error = "missing required config field: " + key;
        return false;
    }
    if (it->second.type != JsonValue::Type::String || it->second.string.empty()) {
        error = "config field must be a non-empty string: " + key;
        return false;
    }
    out = it->second.string;
    return true;
}

bool GetInt64(const JsonValue& obj, const std::string& key, int64_t& out,
              std::string& error) {
    auto it = obj.object.find(key);
    if (it == obj.object.end()) {
        error = "missing required config field: " + key;
        return false;
    }
    if (it->second.type != JsonValue::Type::Number) {
        error = "config field must be a number: " + key;
        return false;
    }
    double value = it->second.number;
    if (!std::isfinite(value) || value < 1 || value > 9007199254740991.0 ||
        std::floor(value) != value) {
        error = "config field must be a positive integer: " + key;
        return false;
    }
    out = static_cast<int64_t>(value);
    return true;
}

bool GetOptionalUid(const JsonValue& obj, const std::string& key, int64_t& out,
                    std::string& error) {
    auto it = obj.object.find(key);
    if (it == obj.object.end()) {
        return true;
    }
    if (it->second.type != JsonValue::Type::Number) {
        error = "config field must be a number: " + key;
        return false;
    }
    double value = it->second.number;
    if (!std::isfinite(value) || value < 0 || value > 4294967295.0 ||
        std::floor(value) != value) {
        error = "config field must be a non-negative integer UID: " + key;
        return false;
    }
    out = static_cast<int64_t>(value);
    return true;
}

bool OldPrefix(const std::string& value, const std::string& prefix) {
    if (value.size() < prefix.size()) {
        return false;
    }
    for (size_t i = 0; i < prefix.size(); ++i) {
        const unsigned char a = static_cast<unsigned char>(value[i]);
        const unsigned char b = static_cast<unsigned char>(prefix[i]);
        const unsigned char al = (a >= 'A' && a <= 'Z') ? static_cast<unsigned char>(a - 'A' + 'a') : a;
        const unsigned char bl = (b >= 'A' && b <= 'Z') ? static_cast<unsigned char>(b - 'A' + 'a') : b;
        if (al != bl) {
            return false;
        }
    }
    return true;
}

bool ValidateInstanceId(const std::string& instance_id, const std::string& engine,
                        std::string& error) {
    if (instance_id.empty()) {
        error = "instance_id must not be empty";
        return false;
    }
    if (instance_id.size() > 64) {
        error = "instance_id is too long (max 64 bytes)";
        return false;
    }
    for (size_t i = 0; i < instance_id.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(instance_id[i]);
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) {
            error = "instance_id contains invalid character; allowed [A-Za-z0-9._-]";
            return false;
        }
    }
    const unsigned char first = static_cast<unsigned char>(instance_id[0]);
    if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') ||
          (first >= '0' && first <= '9'))) {
        error = "instance_id must start with an alphanumeric character";
        return false;
    }
    if (instance_id.find("..") != std::string::npos) {
        error = "instance_id must not contain '..'";
        return false;
    }
    if (!engine.empty() && (OldPrefix(instance_id, engine + "-") ||
                            OldPrefix(instance_id, engine + "_") ||
                            OldPrefix(instance_id, engine + ".") ||
                            instance_id.size() == engine.size() && OldPrefix(instance_id, engine))) {
        error = "instance_id must not carry the engine prefix '" + engine + "'";
        return false;
    }
    return true;
}

} // namespace

bool ValidateZeekConfig(const PluginConfig& cfg, std::string& error) {
    if (!ValidateInstanceId(cfg.instance_id, "zeek", error)) {
        return false;
    }
    if (cfg.socket_dir != "/run/xbits/sockets") {
        error = "socket_dir must be exactly /run/xbits/sockets";
        return false;
    }
    const std::string expected_status =
        "/run/xbits/status/zeek-" + cfg.instance_id + ".sock";
    if (cfg.status_socket_path != expected_status) {
        error = "status_socket_path must be exactly " + expected_status;
        return false;
    }
    const std::map<std::string, std::string> expected_map = {
        {"weird", "weird"},
        {"xbits_http_raw", "raw"},
        {"*", "meta"},
    };
    if (cfg.stream_map != expected_map) {
        error = "stream_map must be exactly {weird:weird,xbits_http_raw:raw,*:meta}";
        return false;
    }
    return true;
}

bool LoadConfig(const std::string& path, PluginConfig& out, std::string& error) {
    std::ifstream input(path);
    if (!input) {
        error = "cannot read zeek plugin config: " + path;
        return false;
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    const std::string raw = buffer.str();

    JsonValue root;
    JsonParser parser(raw);
    if (!parser.Parse(root, error)) {
        error = "invalid zeek plugin config JSON: " + error;
        return false;
    }
    if (root.type != JsonValue::Type::Object) {
        error = "zeek plugin config root must be a JSON object";
        return false;
    }

    PluginConfig cfg;
    if (!GetString(root, "schema", cfg.schema, error)) {
        return false;
    }
    if (cfg.schema != "xbits.zeek.logwriter.config.v1") {
        error = "plugin config schema must be xbits.zeek.logwriter.config.v1";
        return false;
    }
    if (!GetString(root, "probe_id", cfg.probe_id, error) ||
        !GetString(root, "iface", cfg.iface, error) ||
        !GetString(root, "instance_id", cfg.instance_id, error) ||
        !GetString(root, "capture_point_id", cfg.capture_point_id, error) ||
        !GetString(root, "socket_dir", cfg.socket_dir, error) ||
        !GetString(root, "status_socket_path", cfg.status_socket_path, error)) {
        return false;
    }
    if (!GetOptionalUid(root, "gateway_uid", cfg.gateway_uid, error)) {
        return false;
    }

    auto sm_it = root.object.find("stream_map");
    if (sm_it == root.object.end() || sm_it->second.type != JsonValue::Type::Object ||
        sm_it->second.object.empty()) {
        error = "config field stream_map must be a non-empty object";
        return false;
    }
    for (const auto& [key, value] : sm_it->second.object) {
        if (key.empty() || value.type != JsonValue::Type::String) {
            error = "stream_map keys and values must be strings";
            return false;
        }
        if (value.string != "meta" && value.string != "weird" &&
            value.string != "raw") {
            error = "stream_map target must be meta|weird|raw: " + value.string;
            return false;
        }
        cfg.stream_map[key] = value.string;
    }
    if (cfg.stream_map.find("*") == cfg.stream_map.end()) {
        error = "stream_map must declare a default '*' binding";
        return false;
    }

    auto q_it = root.object.find("queue");
    if (q_it == root.object.end() || q_it->second.type != JsonValue::Type::Object) {
        error = "config field queue must be an object";
        return false;
    }
    if (!GetInt64(q_it->second, "max_bytes", cfg.queue_max_bytes, error) ||
        !GetInt64(q_it->second, "max_items", cfg.queue_max_items, error)) {
        return false;
    }

    if (!ValidateZeekConfig(cfg, error)) {
        return false;
    }
    out = std::move(cfg);
    return true;
}

std::string SelectStream(const PluginConfig& config, const std::string& path,
                         const std::string& filter_name, bool* matched) {
    auto select = [&](const std::string& key, bool& found) -> std::string {
        auto it = config.stream_map.find(key);
        if (it != config.stream_map.end()) {
            found = true;
            return it->second;
        }
        auto fit = config.stream_map.find("filter:" + key);
        if (fit != config.stream_map.end()) {
            found = true;
            return fit->second;
        }
        return {};
    };

    bool found = false;
    std::string stream;
    if (!path.empty()) {
        stream = select(path, found);
    }
    if (!found && !filter_name.empty()) {
        stream = select(filter_name, found);
    }
    if (!found) {
        auto it = config.stream_map.find("*");
        if (it != config.stream_map.end()) {
            stream = it->second;
            found = true;
        }
    }
    if (matched != nullptr) {
        *matched = found;
    }
    return stream.empty() ? "meta" : stream;
}

} // namespace xbits::logwriter
