// xbits-logwriter configuration stub (xbits.zeek.logwriter.config.v1).
// Draft only: TODO(impl) replace the parser stub with the frozen r3 config schema.
#pragma once

#include <cstdint>
#include <map>
#include <string>

namespace xbits::logwriter {

struct PluginConfig {
    std::string schema = "xbits.zeek.logwriter.config.v1";
    std::string probe_id;
    std::string iface;
    std::string instance_id;
    std::string capture_point_id;
    std::string socket_dir = "/run/xbits/sockets";
    std::map<std::string, std::string> stream_map;
    int64_t queue_max_bytes = 16777216;
    int64_t queue_max_items = 8192;
    std::string status_socket_path = "/run/xbits/status/zeek-zeek-01.sock"; // r3 pattern /run/xbits/status/<engine>-<instance_id>.sock
};

// Reads /etc/xbits/zeek-plugin.conf (read-only bind mount).
// TODO(impl): implement JSON parsing and schema validation for
// xbits.zeek.logwriter.config.v1; this stub only checks file readability.
bool LoadConfig(const std::string& path, PluginConfig& out, std::string& error);

} // namespace xbits::logwriter
