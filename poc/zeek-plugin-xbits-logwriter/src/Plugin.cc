#include "Plugin.h"

#include <memory>

#include "RawHttpTap.h"
#include "XbitsLogWriter.h"
#include "zeek/logging/Component.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace xbits::plugin::LogWriter {
Plugin plugin;
}

using namespace xbits::plugin::LogWriter;

zeek::plugin::Configuration Plugin::Configure() {
    AddComponent(new zeek::logging::Component(
        "XbitsLogWriter", xbits::logging::writer::XbitsLogWriter::Instantiate));

    zeek::plugin::Configuration config;
    config.name = "Xbits::LogWriter";
    config.description =
        "Non-blocking length_prefix_u32be Log::Writer for xbits local gateway sockets";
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
    adapter->AddTapAnalyzer(
        std::make_unique<xbits::plugin::rawhttp::RawHttpTap>(conn));
}

void Plugin::Done() {
    xbits::logging::writer::ShutdownRuntime();
    zeek::plugin::Plugin::Done();
}
