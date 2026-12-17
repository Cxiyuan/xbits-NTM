#include "Plugin.h"

#include <arpa/inet.h>

#include <memory>

#include "analyzer/session_analyzer.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace xbits::plugin::db {
Plugin plugin;
}

using namespace xbits::plugin::db;

zeek::plugin::Configuration Plugin::Configure() {
    zeek::plugin::Configuration config;
    config.name = "Xbits::DB";
    config.description =
        "Safe native database protocol observation for PostgreSQL, MySQL, Redis, MSSQL and Oracle";
    config.version.major = 0;
    config.version.minor = 1;
    config.version.patch = 0;
    return config;
}

void Plugin::InitPreScript() {
    EnableHook(zeek::plugin::HOOK_SETUP_ANALYZER_TREE);
    zeek::plugin::Plugin::InitPreScript();
}

void Plugin::HookSetupAnalyzerTree(zeek::Connection* conn) {
    if (conn == nullptr || conn->ConnTransport() != TRANSPORT_TCP) {
        return;
    }
    auto* adapter = conn->GetSessionAdapter();
    if (adapter == nullptr) {
        return;
    }
    const auto server_port =
        static_cast<std::uint16_t>(ntohs(static_cast<std::uint16_t>(conn->RespPort())));
    std::optional<xbits::db::Protocol> protocol;
    switch (server_port) {
    case 5432: protocol = xbits::db::Protocol::kPostgresql; break;
    case 3306: protocol = xbits::db::Protocol::kMysql; break;
    case 6379: protocol = xbits::db::Protocol::kRedis; break;
    case 1433: protocol = xbits::db::Protocol::kMssql; break;
    case 1521:
    case 2484: protocol = xbits::db::Protocol::kOracle; break;
    default: return;
    }
    adapter->AddTapAnalyzer(std::make_unique<xbits::db::SessionAnalyzer>(
        conn, *protocol));
}
