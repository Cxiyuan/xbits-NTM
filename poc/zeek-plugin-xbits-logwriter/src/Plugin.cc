#include "Plugin.h"

#include "XbitsLogWriter.h"
#include "zeek/logging/Component.h"

namespace xbits::plugin::LogWriter {
Plugin plugin;
}

using namespace xbits::plugin::LogWriter;

zeek::plugin::Configuration Plugin::Configure() {
    // Registers the custom Log::Writer backend.
    // TODO(impl): confirm the script-level Log::Writer enum/name and how
    // stream_map selects stream=meta|weird|raw from filter/writer metadata.
    AddComponent(new zeek::logging::Component(
        "XbitsLogWriter", xbits::logging::writer::XbitsLogWriter::Instantiate));

    zeek::plugin::Configuration config;
    config.name = "Xbits::LogWriter";
    config.description = "Send raw Zeek log records to the local xbits Kafka gateway socket (draft)";
    config.version.major = 0;
    config.version.minor = 1;
    config.version.patch = 0;
    return config;
}
