#include "Plugin.h"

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
