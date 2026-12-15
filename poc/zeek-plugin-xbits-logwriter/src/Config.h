// xbits-logwriter configuration (schema xbits.zeek.logwriter.config.v1).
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
    std::string status_socket_path;
};

// Reads /etc/xbits/zeek-plugin.conf (read-only bind mount).
bool LoadConfig(const std::string& path, PluginConfig& out, std::string& error);

// Selects meta|weird|raw from the protected stream_map using writer metadata,
// never by inspecting payload bytes.
std::string SelectStream(const PluginConfig& config, const std::string& path,
                         const std::string& filter_name, bool* matched);

} // namespace xbits::logwriter
