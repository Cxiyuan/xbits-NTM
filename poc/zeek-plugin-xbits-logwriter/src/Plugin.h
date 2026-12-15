// Zeek plugin registration for xbits-logwriter.
#pragma once

#include "zeek/Conn.h"
#include "zeek/plugin/Plugin.h"

namespace xbits::plugin::LogWriter {

class Plugin : public zeek::plugin::Plugin {
public:
    void Done() override;

protected:
    zeek::plugin::Configuration Configure() override;
    void InitPreScript() override;
    void HookSetupAnalyzerTree(zeek::Connection* conn) override;
};

extern Plugin plugin;

} // namespace xbits::plugin::LogWriter
