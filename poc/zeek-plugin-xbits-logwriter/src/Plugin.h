// Draft Zeek plugin registration skeleton for xbits-logwriter.
// TODO(impl): confirm plugin API against the Zeek 9.0.2 installed headers.
#pragma once

#include "zeek/plugin/Plugin.h"

namespace xbits::plugin::LogWriter {

class Plugin : public zeek::plugin::Plugin {
protected:
    zeek::plugin::Configuration Configure() override;
};

extern Plugin plugin;

} // namespace xbits::plugin::LogWriter
