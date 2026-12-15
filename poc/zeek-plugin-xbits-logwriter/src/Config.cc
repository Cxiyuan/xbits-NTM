#include "Config.h"

#include <fstream>
#include <sstream>

namespace xbits::logwriter {

bool LoadConfig(const std::string& path, PluginConfig& out, std::string& error) {
    std::ifstream input(path);
    if (!input) {
        error = "cannot read zeek plugin config: " + path;
        return false;
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    const std::string raw = buffer.str();

    // TODO(impl): parse the JSON config and require schema, probe_id, iface,
    // instance_id, capture_point_id, socket_dir, stream_map, queue,
    // status_socket_path exactly as xbits.zeek.logwriter.config.v1.
    if (raw.find("xbits.zeek.logwriter.config.v1") == std::string::npos) {
        error = "plugin config schema xbits.zeek.logwriter.config.v1 not found (stub parser)";
        return false;
    }
    // Stub defaults are retained; TODO(impl) extract real values from JSON.
    return true;
}

} // namespace xbits::logwriter
