// Zeek plugin registration for xbits-db.
#pragma once

#include "zeek/plugin/Plugin.h"

namespace xbits::plugin::db {

class Plugin final : public zeek::plugin::Plugin {
protected:
    zeek::plugin::Configuration Configure() override;
};

extern Plugin plugin;

} // namespace xbits::plugin::db
