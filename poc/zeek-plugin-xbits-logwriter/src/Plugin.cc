#include "Plugin.h"

#include "XbitsLogWriter.h"
#include "zeek/logging/Component.h"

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

void Plugin::Done() {
    xbits::logging::writer::ShutdownRuntime();
    zeek::plugin::Plugin::Done();
}
